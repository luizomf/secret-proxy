// secret-proxy-keychain: the macOS "keychain-acl" store's only door to the
// login Keychain.
//
// Why a helper: a Keychain item is readable without a prompt only by the
// program that created it. For a self-signed program macOS identifies
// "the program" by its exact code hash (the item's partition list says
// cdhash:...), so a rebuilt binary loses access. This helper is built and
// signed once and then left alone; the proxy is rebuilt freely. A new
// build can't read the old one's items and never deletes them: their
// values move out through another store first (docs/install.md,
// "Rebuilding the helper").
//
// It answers only the signed proxy: its parent process must satisfy
//   identifier "local.secret-proxy" and certificate leaf = <this helper's
//   own signing certificate>
// A shell, an agent or /usr/bin/security gets nothing: the helper refuses
// them, and the Keychain raises a password dialog for any other program.
// That stops accidents, not attackers: code running as the proxy, or a
// binary signed with the same key, is answered.
//
// usage: secret-proxy-keychain get|set|del|has NAME
//   get  value on stdout            set  value from stdin (replaces a
//   del  delete                          value it can read; never deletes)
//   has  exit 0 when stored (no value read)
// Item: login Keychain, generic password, service "secret-proxy:NAME",
// account $USER. Exit: 0 ok, 44 not stored, 1 anything else (stderr says
// what; never a value). It never raises a Keychain dialog.
//
// SecKeychain* calls are deprecated but are the file-based Keychain's API;
// the data-protection Keychain needs entitlements a self-signed program
// cannot have.

#include <CommonCrypto/CommonDigest.h>
#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>
#include <pwd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define CALLER_ID "local.secret-proxy"
#define NOT_STORED 44
#define MAX_VALUE 65536

static int fail(const char *what, OSStatus st) {
  char msg[256] = "";
  CFStringRef s = SecCopyErrorMessageString(st, NULL);
  if (s) {
    CFStringGetCString(s, msg, sizeof msg, kCFStringEncodingUTF8);
    CFRelease(s);
  }
  fprintf(stderr, "secret-proxy-keychain: %s: %s (%d)\n", what, msg, (int)st);
  if (st == errSecAuthFailed || st == errSecInvalidOwnerEdit)
    fprintf(stderr, "secret-proxy-keychain: outside the GUI session (SSH, su, cron, a launchd job) this is the Keychain not answering: "
                    "nothing is wrong with the item; run it from the GUI session and change nothing. "
                    "In the GUI session the item belongs to another program or another build of this helper, which this one can't read. "
                    "If its value still matters, move it out with the build that wrote it first (docs/install.md, Rebuilding the helper). Otherwise delete it "
                    "(security delete-generic-password -a \"$USER\" -s %s never asks), then store the value again: secret-proxy set NAME\n", what);
  if (st == errSecInteractionNotAllowed)
    fprintf(stderr, "secret-proxy-keychain: the login Keychain is locked here (an SSH session?); run it from the GUI session\n");
  return st == errSecItemNotFound ? NOT_STORED : 1;
}

// leaf_hash writes the hex SHA-1 of this program's signing certificate.
// An ad-hoc or unsigned build has none.
static int leaf_hash(char out[41]) {
  SecCodeRef self = NULL;
  CFDictionaryRef info = NULL;
  int ok = 0;
  if (SecCodeCopySelf(kSecCSDefaultFlags, &self) == errSecSuccess &&
      SecCodeCopySigningInformation(self, kSecCSSigningInformation, &info) == errSecSuccess) {
    CFArrayRef certs = CFDictionaryGetValue(info, kSecCodeInfoCertificates);
    if (certs && CFArrayGetCount(certs) > 0) {
      SecCertificateRef leaf = (SecCertificateRef)CFArrayGetValueAtIndex(certs, 0);
      CFDataRef der = SecCertificateCopyData(leaf);
      if (der) {
        // Security hashes the DER with SHA-1 for "certificate leaf = H".
        unsigned char md[CC_SHA1_DIGEST_LENGTH];
        CC_SHA1(CFDataGetBytePtr(der), (CC_LONG)CFDataGetLength(der), md);
        for (int i = 0; i < CC_SHA1_DIGEST_LENGTH; i++) snprintf(out + 2 * i, 3, "%02x", md[i]);
        CFRelease(der);
        ok = 1;
      }
    }
  }
  if (info) CFRelease(info);
  if (self) CFRelease(self);
  return ok;
}

// caller_is_proxy: the parent process runs code signed as the proxy with
// this helper's own certificate.
static int caller_is_proxy(void) {
  char leaf[41];
  if (!leaf_hash(leaf)) {
    fprintf(stderr, "secret-proxy-keychain: this helper is not signed with a certificate (ad-hoc build?); run: just helper-install\n");
    return 0;
  }
  char text[160];
  snprintf(text, sizeof text, "identifier \"%s\" and certificate leaf = H\"%s\"", CALLER_ID, leaf);
  CFStringRef reqText = CFStringCreateWithCString(NULL, text, kCFStringEncodingUTF8);
  SecRequirementRef req = NULL;
  SecCodeRef parent = NULL;
  int ok = 0;
  pid_t ppid = getppid();
  CFNumberRef pid = CFNumberCreate(NULL, kCFNumberIntType, &ppid);
  const void *k[] = {kSecGuestAttributePid}, *v[] = {pid};
  CFDictionaryRef attrs = (reqText && pid) ? CFDictionaryCreate(NULL, k, v, 1, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks) : NULL;
  if (attrs && SecRequirementCreateWithString(reqText, kSecCSDefaultFlags, &req) == errSecSuccess &&
      SecCodeCopyGuestWithAttributes(NULL, attrs, kSecCSDefaultFlags, &parent) == errSecSuccess &&
      SecCodeCheckValidity(parent, kSecCSDefaultFlags, req) == errSecSuccess)
    ok = 1;
  if (!ok)
    fprintf(stderr, "secret-proxy-keychain: refused: the calling program is not the signed secret-proxy "
                    "(this helper only answers it). If the proxy was rebuilt, sign it: just install-mac. "
                    "If its file was replaced while it runs, restart it\n");
  if (parent) CFRelease(parent);
  if (req) CFRelease(req);
  if (attrs) CFRelease(attrs);
  if (pid) CFRelease(pid);
  if (reqText) CFRelease(reqText);
  return ok;
}

static CFStringRef cfstr(const char *s) { return CFStringCreateWithCString(NULL, s, kCFStringEncodingUTF8); }

static int valid_name(const char *n) {
  size_t len = strlen(n);
  if (len == 0 || len > 128) return 0;
  for (const char *p = n; *p; p++)
    if (!((*p >= 'A' && *p <= 'Z') || (*p >= 'a' && *p <= 'z') || (*p >= '0' && *p <= '9') || *p == '_' || *p == '-' || *p == '.'))
      return 0;
  return 1;
}

// untouched reports a set that changed nothing.
static int untouched(const char *service, OSStatus st) {
  int rc = fail(service, st);
  fprintf(stderr, "secret-proxy-keychain: set %s: nothing stored; the item, if any, is as it was\n", service);
  return rc;
}

// set_item stores data under q, replacing the value only of an item this
// helper can read. It never deletes: the login Keychain refuses a read
// with errSecAuthFailed both for an item it can't open (another build's or
// another program's) and when it doesn't answer at all (outside the GUI
// session: SSH, su, cron, a launchd job). Those look the same from here,
// and deleting in the second case loses the only copy of the value.
//   readable    ours: one SecItemUpdate changes the value in place (no
//               delete, so a failed update leaves the old value);
//   not found   add it (an item that appears meanwhile makes the add fail,
//               and stays as it was);
//   else        fail and touch nothing; fail() names the command that
//               deletes an item that really is someone else's.
static int set_item(CFMutableDictionaryRef q, CFDataRef data, const char *service) {
  CFMutableDictionaryRef probe = CFDictionaryCreateMutableCopy(NULL, 0, q);
  if (!probe) return untouched(service, errSecAllocate);
  CFDictionarySetValue(probe, kSecReturnData, kCFBooleanTrue);
  CFTypeRef had = NULL;
  OSStatus st = SecItemCopyMatching(probe, &had);
  if (had) CFRelease(had);
  CFRelease(probe);
  if (st == errSecSuccess) {
    const void *uk[] = {kSecValueData}, *uv[] = {data};
    CFDictionaryRef change = CFDictionaryCreate(NULL, uk, uv, 1, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    st = change ? SecItemUpdate(q, change) : errSecAllocate;
    if (change) CFRelease(change);
    return st == errSecSuccess ? 0 : untouched(service, st);
  }
  if (st != errSecItemNotFound) return untouched(service, st);
  CFDictionarySetValue(q, kSecValueData, data);
  CFStringRef label = cfstr(service);
  if (label) {
    CFDictionarySetValue(q, kSecAttrLabel, label);
    CFRelease(label);
  }
  st = SecItemAdd(q, NULL);
  return st == errSecSuccess ? 0 : untouched(service, st);
}

int main(int argc, char **argv) {
  if (argc != 3 || !valid_name(argv[2])) {
    fprintf(stderr, "usage: secret-proxy-keychain get|set|del|has NAME\n");
    return 2;
  }
  const char *cmd = argv[1];
  // Refuse; never a dialog. If that can't be set, do nothing at all.
  if (SecKeychainSetUserInteractionAllowed(false) != errSecSuccess) {
    fprintf(stderr, "secret-proxy-keychain: could not turn Keychain dialogs off; nothing done\n");
    return 1;
  }
  if (!caller_is_proxy()) return 1;

  // $USER first: it is what `security -a "$USER"` and the keychain store
  // use, so both stores name the same account.
  const char *user = getenv("USER");
  if (!user || !*user) {
    struct passwd *pw = getpwuid(getuid());
    user = pw ? pw->pw_name : "";
  }
  char service[160];
  snprintf(service, sizeof service, "secret-proxy:%s", argv[2]);

  CFMutableDictionaryRef q = CFDictionaryCreateMutable(NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
  CFDictionarySetValue(q, kSecClass, kSecClassGenericPassword);
  CFDictionarySetValue(q, kSecAttrService, cfstr(service));
  CFDictionarySetValue(q, kSecAttrAccount, cfstr(user));

  if (!strcmp(cmd, "has")) {
    OSStatus st = SecItemCopyMatching(q, NULL);
    return st == errSecSuccess ? 0 : fail(service, st);
  }
  if (!strcmp(cmd, "get")) {
    CFDictionarySetValue(q, kSecReturnData, kCFBooleanTrue);
    CFTypeRef data = NULL;
    OSStatus st = SecItemCopyMatching(q, &data);
    if (st != errSecSuccess) return fail(service, st);
    size_t n = (size_t)CFDataGetLength(data);
    return fwrite(CFDataGetBytePtr(data), 1, n, stdout) == n && fflush(stdout) == 0 ? 0 : 1;
  }
  if (!strcmp(cmd, "del")) {
    OSStatus st = SecItemDelete(q);
    return st == errSecSuccess ? 0 : fail(service, st);
  }
  if (!strcmp(cmd, "set")) {
    static unsigned char buf[MAX_VALUE + 1];
    size_t n = fread(buf, 1, sizeof buf, stdin);
    if (n == 0 || n > MAX_VALUE) {
      fprintf(stderr, "secret-proxy-keychain: set %s: the value on stdin is empty or over %d bytes; nothing stored\n", argv[2], MAX_VALUE);
      return 1;
    }
    if (ferror(stdin)) {
      fprintf(stderr, "secret-proxy-keychain: set %s: could not read stdin; nothing stored\n", argv[2]);
      return 1;
    }
    CFDataRef data = CFDataCreate(NULL, buf, (CFIndex)n);
    memset(buf, 0, sizeof buf);
    if (!data) {
      fprintf(stderr, "secret-proxy-keychain: set %s: out of memory; nothing stored\n", argv[2]);
      return 1;
    }
    return set_item(q, data, service);
  }
  fprintf(stderr, "usage: secret-proxy-keychain get|set|del|has NAME\n");
  return 2;
}
