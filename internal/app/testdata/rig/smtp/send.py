# smtplib and raw sockets against the relay on 127.0.0.1:2525. Clients
# name themselves: with no network, looking up their own name stalls.
import smtplib
import socket

RELAY = ("127.0.0.1", 2525)


def check(name, fn):
    try:
        fn()
        print("PASS " + name)
    except Exception as e:  # noqa: BLE001
        print("FAIL " + name)
        print("    " + repr(e))


def msg(frm, subject, body="hello"):
    return "From: %s\r\nTo: you@example.org\r\nSubject: %s\r\n\r\n%s\r\n" % (frm, subject, body)


def send(frm, subject, header_from=None, rcpt="you@example.org", body="hello"):
    with smtplib.SMTP(*RELAY, local_hostname="sandbox") as s:
        s.ehlo()
        if "auth" in s.esmtp_features or "starttls" in s.esmtp_features:
            raise AssertionError("the relay offers AUTH or STARTTLS")
        s.sendmail(frm, [rcpt], msg(header_from or frm, subject, body))


def refused(code, fn):
    def run():
        try:
            fn()
        except smtplib.SMTPResponseException as e:
            if e.smtp_code == code:
                return
            raise AssertionError("got %d %r, want %d" % (e.smtp_code, e.smtp_error, code))
        except smtplib.SMTPRecipientsRefused as e:
            got = list(e.recipients.values())[0][0]
            if got == code:
                return
            raise AssertionError("recipient refused %d, want %d" % (got, code))
        raise AssertionError("sent")
    return run


def raw(lines):
    """Sends raw bytes after EHLO/MAIL/RCPT/DATA; returns what comes back."""
    c = socket.create_connection(RELAY, timeout=20)
    f = c.makefile("rb")
    out = [f.readline()]
    for cmd in [b"EHLO raw\r\n", b"MAIL FROM:<bot@rig.invalid>\r\n", b"RCPT TO:<you@example.org>\r\n", b"DATA\r\n"]:
        c.sendall(cmd)
        while True:
            line = f.readline()
            out.append(line)
            if line[3:4] != b"-":
                break
    c.sendall(lines)
    try:
        while True:
            line = f.readline()
            if not line:
                break
            out.append(line)
    except OSError:
        pass
    c.close()
    return b"".join(out)


def smuggle(payload):
    def run():
        got = raw(payload)
        last = got.strip().split(b"\r\n")[-1]
        if not last.startswith(b"554 5.6.0"):
            raise AssertionError(got)
    return run


check("python: bot@rig.invalid over STARTTLS", lambda: send("bot@rig.invalid", "rig python starttls", "Rig Bot <bot@rig.invalid>"))
check("python: alerts@rig.invalid over implicit TLS", lambda: send("alerts@rig.invalid", "rig python implicit", "=?utf-8?q?Al=C3=A9rts?= <alerts@rig.invalid>"))
check("python: oauth@rig.invalid via Dovecot, AUTH XOAUTH2", lambda: send("oauth@rig.invalid", "rig python xoauth2"))
check("python: oauth@rig.invalid again (the held token)", lambda: send("oauth@rig.invalid", "rig python xoauth2 again"))
check("python: dot-stuffed lines arrive whole", lambda: send("bot@rig.invalid", "rig python dots", body=".leading dot\r\n..two dots\r\n."))
check("refused: an account granted to another sandbox", refused(550, lambda: send("other@rig.invalid", "rig evil other")))
check("refused: a sender no account allows", refused(550, lambda: send("evil@rig.invalid", "rig evil sender")))
check("refused: header From not allowed", refused(550, lambda: send("bot@rig.invalid", "rig evil header", "ceo@rig.invalid")))
check("refused: null sender", refused(550, lambda: send("", "rig evil null")))
def client_auth():
    s = smtplib.SMTP(*RELAY, local_hostname="sandbox")
    code, _ = s.docmd("AUTH", "PLAIN AGJvdABwYXNz")
    s.close()
    if code != 503:
        raise AssertionError("AUTH answered %d" % code)


check("refused: client AUTH", client_auth)
check("refused: a server with no STARTTLS (plain text sign-in)", refused(451, lambda: send("plain@rig.invalid", "rig evil plain")))
check("refused: a server whose certificate doesn't verify", refused(451, lambda: send("nocert@rig.invalid", "rig evil nocert")))
check("refused: smuggling with <LF>.<LF>", smuggle(
    b"From: bot@rig.invalid\r\nSubject: rig evil smuggle 1\r\n\r\nx\n.\nMAIL FROM:<bot@rig.invalid>\r\nRCPT TO:<you@example.org>\r\nDATA\r\nFrom: ceo@rig.invalid\r\nSubject: rig evil smuggled 1\r\n\r\nx\r\n.\r\n"))
check("refused: smuggling with <CR>.<CR>", smuggle(
    b"From: bot@rig.invalid\r\nSubject: rig evil smuggle 2\r\n\r\nx\r.\rMAIL FROM:<bot@rig.invalid>\r\nRCPT TO:<you@example.org>\r\nDATA\r\nFrom: ceo@rig.invalid\r\nSubject: rig evil smuggled 2\r\n\r\nx\r\n.\r\n"))
check("refused: smuggling with <CR><LF>.<LF>", smuggle(
    b"From: bot@rig.invalid\r\nSubject: rig evil smuggle 3\r\n\r\nx\r\n.\nMAIL FROM:<bot@rig.invalid>\r\nRCPT TO:<you@example.org>\r\nDATA\r\nFrom: ceo@rig.invalid\r\nSubject: rig evil smuggled 3\r\n\r\nx\r\n.\r\n"))
