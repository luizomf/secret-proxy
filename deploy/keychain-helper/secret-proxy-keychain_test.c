// Tests for the helper's set: the helper's own source, with the four
// SecItem calls set uses swapped for an in-memory Keychain. No real
// Keychain is touched, so it runs anywhere clang and the macOS SDK do,
// SSH included. Run by TestKeychainHelperSet (internal/store).
//
// The case that matters: the login Keychain answers a read it can't serve
// with errSecAuthFailed, both for an item of another build and outside the
// GUI session, where the item is ours and its value the only copy. set
// must never delete on that answer.

#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>
#include <stdio.h>
#include <string.h>

static OSStatus fake_copy(CFDictionaryRef q, CFTypeRef *out);
static OSStatus fake_update(CFDictionaryRef q, CFDictionaryRef change);
static OSStatus fake_add(CFDictionaryRef q, CFTypeRef *out);
static OSStatus fake_delete(CFDictionaryRef q);

#define SecItemCopyMatching fake_copy
#define SecItemUpdate fake_update
#define SecItemAdd fake_add
#define SecItemDelete fake_delete
#define main helper_main
#include "secret-proxy-keychain.c"
#undef main

// The fake Keychain holds one item.
enum holder { ABSENT, OURS, FOREIGN };
static struct {
  enum holder item;
  char value[64];
  OSStatus read;  // when set, every read answers this (the Keychain not answering, locked)
  OSStatus write; // when set, add and update answer this
  int reads, updates, adds, deletes;
} kc;

static void reset(enum holder item, const char *value) {
  memset(&kc, 0, sizeof kc);
  kc.item = item;
  snprintf(kc.value, sizeof kc.value, "%s", value);
}

static void take(CFDataRef d) {
  CFIndex n = CFDataGetLength(d);
  if (n >= (CFIndex)sizeof kc.value) n = sizeof kc.value - 1;
  memcpy(kc.value, CFDataGetBytePtr(d), (size_t)n);
  kc.value[n] = 0;
}

static OSStatus fake_copy(CFDictionaryRef q, CFTypeRef *out) {
  kc.reads++;
  if (kc.read) return kc.read;
  if (kc.item == ABSENT) return errSecItemNotFound;
  if (kc.item == FOREIGN) return errSecAuthFailed;
  if (out && CFDictionaryGetValue(q, kSecReturnData) == kCFBooleanTrue)
    *out = CFDataCreate(NULL, (const UInt8 *)kc.value, (CFIndex)strlen(kc.value));
  return errSecSuccess;
}

// is_query: q names the item and asks for nothing back, as SecItemUpdate
// and SecItemAdd want it (the probe's kSecReturnData there
// would be a bug the real Keychain rejects).
static int is_query(CFDictionaryRef q) {
  return CFDictionaryGetValue(q, kSecClass) == kSecClassGenericPassword && !CFDictionaryContainsKey(q, kSecReturnData);
}

static OSStatus fake_update(CFDictionaryRef q, CFDictionaryRef change) {
  kc.updates++;
  if (!is_query(q) || CFDictionaryContainsKey(q, kSecValueData)) return errSecParam;
  if (kc.write) return kc.write;
  if (kc.item != OURS) return errSecItemNotFound;
  take(CFDictionaryGetValue(change, kSecValueData));
  return errSecSuccess;
}

static OSStatus fake_add(CFDictionaryRef q, CFTypeRef *out) {
  (void)out;
  kc.adds++;
  if (!is_query(q) || !CFDictionaryContainsKey(q, kSecValueData)) return errSecParam;
  if (kc.write) return kc.write;
  if (kc.item != ABSENT) return errSecDuplicateItem;
  kc.item = OURS;
  take(CFDictionaryGetValue(q, kSecValueData));
  return errSecSuccess;
}

// A delete goes through even where reads get no answer (the bug's half).
static OSStatus fake_delete(CFDictionaryRef q) {
  (void)q;
  kc.deletes++;
  kc.item = ABSENT;
  return errSecSuccess;
}

static int failures, cases;

static void expect(int ok, const char *test, const char *what) {
  if (!ok) {
    failures++;
    printf("FAIL  %s: %s\n", test, what);
  }
}

// set runs set_item with a fresh query, as main builds it.
static int set(const char *value) {
  cases++;
  CFMutableDictionaryRef q = CFDictionaryCreateMutable(NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
  CFDictionarySetValue(q, kSecClass, kSecClassGenericPassword);
  CFDataRef d = CFDataCreate(NULL, (const UInt8 *)value, (CFIndex)strlen(value));
  int rc = set_item(q, d, "secret-proxy:TEST");
  CFRelease(d);
  CFRelease(q);
  return rc;
}

// untouched: set failed and the fake Keychain holds what it held before.
static void untouched_check(const char *test, int rc, enum holder item, const char *value) {
  expect(rc != 0, test, "set reported success");
  expect(kc.deletes == 0, test, "set deleted the item");
  expect(kc.item == item, test, "the item changed hands");
  expect(strcmp(kc.value, value) == 0, test, "the stored value changed");
}

int main(void) {
  freopen("/dev/null", "w", stderr); // fail()'s advice; only verdicts here
  const char *t;

  t = "the Keychain doesn't answer (outside the GUI session)";
  reset(OURS, "old");
  kc.read = errSecAuthFailed;
  kc.write = errSecAuthFailed;
  untouched_check(t, set("new"), OURS, "old");
  expect(kc.adds == 0 && kc.updates == 0, t, "set wrote anyway");

  t = "another build's or another program's item";
  reset(FOREIGN, "theirs");
  untouched_check(t, set("new"), FOREIGN, "theirs");
  expect(kc.adds == 0 && kc.updates == 0, t, "set wrote anyway");

  t = "a locked Keychain";
  reset(OURS, "old");
  kc.read = errSecInteractionNotAllowed;
  untouched_check(t, set("new"), OURS, "old");
  expect(kc.adds == 0 && kc.updates == 0, t, "set wrote anyway");

  t = "our item: replaced in place";
  reset(OURS, "old");
  expect(set("new") == 0, t, "set failed");
  expect(kc.updates == 1 && kc.adds == 0 && kc.deletes == 0, t, "not one update alone");
  expect(strcmp(kc.value, "new") == 0, t, "the new value isn't stored");

  t = "our item, the update fails";
  reset(OURS, "old");
  kc.write = errSecIO;
  untouched_check(t, set("new"), OURS, "old");

  t = "no item: added";
  reset(ABSENT, "");
  expect(set("new") == 0, t, "set failed");
  expect(kc.adds == 1 && kc.updates == 0 && kc.deletes == 0, t, "not one add alone");
  expect(kc.item == OURS && strcmp(kc.value, "new") == 0, t, "the new value isn't stored");

  t = "an item appears between the read and the add";
  reset(FOREIGN, "theirs");
  kc.read = errSecItemNotFound;
  untouched_check(t, set("new"), FOREIGN, "theirs");

  if (failures) return 1;
  printf("keychain helper set: %d cases ok\n", cases);
  return 0;
}
