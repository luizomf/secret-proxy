"""Python's imaplib and poplib in a sandbox with no network, reading the
rig's mailbox through imap-relay (127.0.0.1:1143) and pop3-relay
(127.0.0.1:1110) with no password: each logs in as an account's name
with a password of its own. Prints PASS or FAIL per check."""

import imaplib
import poplib
import threading
import time
import traceback

IMAP, POP3 = ("127.0.0.1", 1143), ("127.0.0.1", 1110)
MARK = "rig-read-marker"


def check(name, fn):
    try:
        fn()
        print("PASS " + name)
    except Exception:
        print("FAIL " + name)
        for l in traceback.format_exc().splitlines():
            print("    " + l)


def imap(acct):
    m = imaplib.IMAP4(*IMAP)
    m.login(acct, "not the password")
    return m


def append_and_fetch():
    m = imap("MAIL_BOT")
    typ, _ = m.append("INBOX", None, None, ("Subject: rig imap append\r\n\r\n" + MARK + "\r\n").encode())
    assert typ == "OK", typ
    m.select("INBOX")
    typ, data = m.search(None, "SUBJECT", '"rig imap append"')
    assert typ == "OK" and data[0], data
    typ, data = m.fetch(data[0].split()[-1], "(BODY[])")
    assert MARK.encode() in data[0][1], data
    assert "IDLE" in m.capabilities and "STARTTLS" not in m.capabilities, m.capabilities
    m.logout()


def fetch_as(acct):
    def run():
        m = imap(acct)
        typ, data = m.select("INBOX", readonly=True)
        assert typ == "OK" and int(data[0]) >= 1, data
        typ, data = m.fetch("1", "(BODY.PEEK[])")
        assert MARK.encode() in data[0][1], data
        m.logout()
    return run


def idle():
    # IDLE through the relay: an append on another session wakes it.
    m = imap("MAIL_TLS")
    m.select("INBOX")
    def later():
        time.sleep(1)
        o = imap("bot@rig.invalid")  # the account's login names it too
        o.append("INBOX", None, None, b"Subject: rig imap idle\r\n\r\nwake up\r\n")
        o.logout()
    threading.Thread(target=later).start()
    seen = []
    with m.idle(duration=10) as idler:
        for typ, data in idler:
            seen.append(typ)
            if typ == "EXISTS":
                break
    assert "EXISTS" in seen, seen
    m.logout()


def refused(acct, word):
    def run():
        m = imaplib.IMAP4(*IMAP)
        try:
            m.login(acct, "x")
        except imaplib.IMAP4.error as e:
            assert word in str(e), e
            return
        raise AssertionError("logged in as " + acct)
    return run


def pop3_as(acct):
    def run():
        p = poplib.POP3(*POP3)
        p.user(acct)
        p.pass_("not the password")
        n, _ = p.stat()
        assert n >= 1, n
        _, lines, _ = p.retr(1)
        assert MARK.encode() in b"\n".join(lines), lines
        p.quit()
    return run


def pop3_refused(acct, code):
    def run():
        p = poplib.POP3(*POP3)
        p.user(acct)
        try:
            p.pass_("x")
        except poplib.error_proto as e:
            assert code in e.args[0], e
            return
        raise AssertionError("signed in as " + acct)
    return run


check("imaplib STARTTLS account: APPEND, SEARCH, FETCH", append_and_fetch)
check("imaplib implicit TLS account", fetch_as("MAIL_TLS"))
check("imaplib XOAUTH2 account", fetch_as("MAIL_OAUTH"))
check("imaplib XOAUTH2 account again (held token)", fetch_as("MAIL_OAUTH"))
check("imaplib IDLE woken by an APPEND", idle)
check("imaplib: a certificate for another name is refused", refused("MAIL_NOCERT", "UNAVAILABLE"))
check("imaplib: a wrong stored password is refused", refused("MAIL_WRONG", "AUTHENTICATIONFAILED"))
check("imaplib: an account not granted is refused", refused("MAIL_OTHER", "log in as one of"))
check("imaplib: a server without STARTTLS is refused", refused("MAIL_PLAIN", "UNAVAILABLE"))
check("poplib STLS account: STAT, RETR", pop3_as("MAIL_BOT"))
check("poplib implicit TLS account", pop3_as("MAIL_TLS"))
check("poplib XOAUTH2 account", pop3_as("MAIL_OAUTH"))
check("poplib: a wrong stored password is refused", pop3_refused("MAIL_WRONG", b"[AUTH]"))
check("poplib: a server without STLS is refused", pop3_refused("MAIL_PLAIN", b"[SYS/TEMP]"))
