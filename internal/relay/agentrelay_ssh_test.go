package relay

import (
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// sshdRig is a real sshd on loopback, run as this user (no root: it
// takes logins for this user only), that accepts plainKey and any
// certificate ca signs for this user, plus a real ssh-agent.
type sshdRig struct {
	dir, port, user string
	agentSock       string
	keyring         agent.ExtendedAgent
}

func startSSHD(t *testing.T, plainKey, ca ssh.PublicKey) *sshdRig {
	t.Helper()
	sshd, err := exec.LookPath("sshd")
	if err != nil {
		sshd = "/usr/sbin/sshd"
	}
	for _, tool := range []string{sshd, "ssh", "ssh-agent", "ssh-keygen"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip(tool + " not found")
		}
	}
	u, err := user.LookupId(strconv.Itoa(os.Getuid()))
	if err != nil {
		t.Skipf("OpenSSH needs a passwd entry for uid %d: %v", os.Getuid(), err)
	}
	if os.Getuid() == 0 {
		t.Skip("sshd as root wants privilege separation set up; this rig runs as a user")
	}
	rg := &sshdRig{dir: shortDir(t), user: u.Username}
	run := func(name string, args ...string) {
		t.Helper()
		if out, err := exec.Command(name, args...).CombinedOutput(); err != nil {
			t.Fatalf("%s %v: %v\n%s", name, args, err, out)
		}
	}
	hostKey := filepath.Join(rg.dir, "hostkey")
	run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "host", "-f", hostKey)
	auth := string(ssh.MarshalAuthorizedKey(plainKey)) + "cert-authority " + string(ssh.MarshalAuthorizedKey(ca))
	if err := os.WriteFile(filepath.Join(rg.dir, "authorized_keys"), []byte(auth), 0o600); err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, rg.port, _ = net.SplitHostPort(l.Addr().String())
	l.Close()
	cfg := fmt.Sprintf("Port %s\nListenAddress 127.0.0.1\nHostKey %s\nPidFile %s\nAuthorizedKeysFile %s\n"+
		"StrictModes no\nUsePAM no\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n",
		rg.port, hostKey, filepath.Join(rg.dir, "sshd.pid"), filepath.Join(rg.dir, "authorized_keys"))
	cfgPath := filepath.Join(rg.dir, "sshd_config")
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, c := range []*exec.Cmd{
		exec.Command(sshd, "-D", "-e", "-f", cfgPath),
		exec.Command("ssh-agent", "-D", "-a", filepath.Join(rg.dir, "agent")),
	} {
		if err := c.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Process.Kill(); _ = c.Wait() })
	}
	rg.agentSock = filepath.Join(rg.dir, "agent")
	var ac net.Conn
	for range 100 {
		if ac, err = net.Dial("unix", rg.agentSock); err == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ac.Close() })
	rg.keyring = agent.NewClient(ac)
	for range 100 {
		if c, err := net.Dial("tcp", "127.0.0.1:"+rg.port); err == nil {
			c.Close()
			return rg
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("sshd never listened")
	return nil
}

// login runs the real ssh client against the rig with sock as its
// agent, and no key of its own: its output (-v) and error.
func (rg *sshdRig) login(t *testing.T, sock string) (string, error) {
	t.Helper()
	return sshLogin(t, rg.port, rg.user, sock)
}

func sshLogin(t *testing.T, port, user, sock string, opts ...string) (string, error) {
	t.Helper()
	args := []string{
		"-v", "-F", "/dev/null", "-o", "IdentityFile=none", "-o", "BatchMode=yes",
		"-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "ConnectTimeout=10",
	}
	args = append(append(args, opts...), "-p", port, "-l", user, "127.0.0.1", "echo", "logged-in")
	cmd := exec.Command("ssh", args...)
	cmd.Env = append(os.Environ(), "SSH_AUTH_SOCK="+sock)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// startGoSSHD is an in-process SSH server (golang.org/x/crypto/ssh) on
// loopback that takes the public keys accept says yes to, and answers
// any command with "logged-in". It doesn't advertise OpenSSH's hostbound
// extension, so clients log in with the plain "publickey" method.
func startGoSSHD(t *testing.T, accept func(ssh.PublicKey) bool) string {
	t.Helper()
	_, hostPriv, _ := ed25519.GenerateKey(rand.Reader)
	host, _ := ssh.NewSignerFromKey(hostPriv)
	cfg := &ssh.ServerConfig{PublicKeyCallback: func(_ ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
		if accept(k) {
			return &ssh.Permissions{}, nil
		}
		return nil, fmt.Errorf("key not accepted")
	}}
	cfg.AddHostKey(host)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go serveGoSSH(c, cfg)
		}
	}()
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	return port
}

// serveGoSSH answers one connection's commands with "logged-in".
func serveGoSSH(c net.Conn, cfg *ssh.ServerConfig) {
	defer c.Close()
	_, chans, reqs, err := ssh.NewServerConn(c, cfg)
	if err != nil {
		return
	}
	go ssh.DiscardRequests(reqs)
	for nc := range chans {
		ch, creqs, err := nc.Accept()
		if err != nil {
			continue
		}
		for r := range creqs {
			_ = r.Reply(r.Type == "exec", nil)
			if r.Type == "exec" {
				_, _ = io.WriteString(ch, "logged-in\n")
				_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
				_ = ch.Close()
			}
		}
	}
}

// recordMethods sits between a client and the relay at sock and records
// the method of each login request it is asked to sign: the socket to
// give the client instead.
func recordMethods(t *testing.T, sock string) (string, func() []string) {
	t.Helper()
	front := filepath.Join(shortDir(t), "rec")
	ln, err := net.Listen("unix", front)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	var mu sync.Mutex
	var methods []string
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go passRecording(c, sock, func(m string) {
				mu.Lock()
				methods = append(methods, m)
				mu.Unlock()
			})
		}
	}()
	return front, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), methods...)
	}
}

// passRecording passes client c's agent messages on to sock, handing
// record the method of each login it is asked to sign.
func passRecording(c net.Conn, sock string, record func(string)) {
	defer c.Close()
	up, err := net.Dial("unix", sock)
	if err != nil {
		return
	}
	defer up.Close()
	go func() { _, _ = io.Copy(c, up) }()
	for {
		msg, err := readAgentMsg(c)
		if err != nil {
			return
		}
		if m, ok := loginMethod(msg); ok && msg[0] == agentcSignRequest {
			record(m)
		}
		if writeAgentMsg(up, msg) != nil {
			return
		}
	}
}

// loginMethod is the method a sign request's login data names.
func loginMethod(msg []byte) (string, bool) {
	_, rest, ok := sshString(msg[1:])
	if !ok {
		return "", false
	}
	data, _, ok := sshString(rest)
	if !ok {
		return "", false
	}
	_, rest, ok = sshString(data)
	if !ok || len(rest) == 0 || rest[0] != sshMsgUserauthRequest {
		return "", false
	}
	rest = rest[1:]
	var method []byte
	for range 3 {
		if method, rest, ok = sshString(rest); !ok {
			return "", false
		}
	}
	return string(method), true
}

// The real OpenSSH client logs in to a real sshd through the relay: with
// a plain key under -key, and with a certificate identity under its own
// fingerprint. sshd advertises publickey-hostbound@openssh.com, so the
// logins the relay parses are OpenSSH's hostbound kind; an in-process
// server without it gets the plain publickey kind. A key -key
// doesn't grant can't log in, and a certificate identity still can't
// sign a login naming its plain key.
func TestAgentRelaySSHLogin(t *testing.T) {
	plainPub, plainPriv, _ := ed25519.GenerateKey(rand.Reader)
	plain, _ := ssh.NewPublicKey(plainPub)
	certPub, certPriv, _ := ed25519.GenerateKey(rand.Reader)
	certKey, _ := ssh.NewPublicKey(certPub)
	_, otherPriv, _ := ed25519.GenerateKey(rand.Reader)
	_, caPriv, _ := ed25519.GenerateKey(rand.Reader)
	ca, _ := ssh.NewSignerFromKey(caPriv)
	rg := startSSHD(t, plain, ca.PublicKey())
	cert := &ssh.Certificate{Key: certKey, Serial: 1, CertType: ssh.UserCert, KeyId: "bot", ValidPrincipals: []string{rg.user}, ValidBefore: ssh.CertTimeInfinity}
	if err := cert.SignCert(rand.Reader, ca); err != nil {
		t.Fatal(err)
	}
	for _, k := range []agent.AddedKey{
		{PrivateKey: plainPriv},
		{PrivateKey: certPriv, Certificate: cert}, // the certificate identity alone: its plain key isn't loaded
		{PrivateKey: otherPriv},                   // in no authorized_keys
	} {
		if err := rg.keyring.Add(k); err != nil {
			t.Fatal(err)
		}
	}
	other, _ := ssh.NewSignerFromKey(otherPriv)
	relay := func(grant ssh.PublicKey) (string, *syncBuffer) {
		dir := shortDir(t)
		sock := filepath.Join(dir, "relay")
		ln, err := ListenPrivateUnix(sock)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { ln.Close() })
		log := &syncBuffer{}
		r := &agentRelay{name: "vm1", upstream: rg.agentSock, now: time.Now, log: log, keys: map[string]bool{fingerprint(grant.Marshal()): true}}
		go func() { _ = r.serve(ln) }()
		return sock, log
	}
	for _, tt := range []struct {
		name  string
		grant ssh.PublicKey
		ok    bool
	}{
		{"plain key", plain, true},
		{"certificate identity", cert, true},
		{"a key no server takes", other.PublicKey(), false},
	} {
		sock, log := relay(tt.grant)
		front, methods := recordMethods(t, sock)
		out, err := rg.login(t, front)
		if tt.ok != (err == nil && strings.Contains(out, "logged-in")) {
			t.Errorf("%s: login err=%v, want ok=%v\n%s\nrelay log:\n%s", tt.name, err, tt.ok, out, log.String())
			continue
		}
		if !tt.ok {
			continue
		}
		if !strings.Contains(log.String(), `"event":"sign","key":"`+fingerprint(tt.grant.Marshal())+`"`) {
			t.Errorf("%s: no sign line for the granted key:\n%s", tt.name, log.String())
		}
		if m := methods(); len(m) == 0 || m[len(m)-1] != "publickey-hostbound-v00@openssh.com" {
			t.Errorf("%s: login methods signed %q, want OpenSSH's hostbound one", tt.name, m)
		}
	}

	// A server without the hostbound extension: the plain publickey
	// method, from the same real client, through the same relay.
	checker := &ssh.CertChecker{IsUserAuthority: func(k ssh.PublicKey) bool { return string(k.Marshal()) == string(ca.PublicKey().Marshal()) }}
	goPort := startGoSSHD(t, func(k ssh.PublicKey) bool {
		if string(k.Marshal()) == string(plain.Marshal()) {
			return true
		}
		c, ok := k.(*ssh.Certificate)
		return ok && checker.CheckCert(rg.user, c) == nil && checker.IsUserAuthority(c.SignatureKey)
	})
	for _, tt := range []struct {
		name  string
		grant ssh.PublicKey
	}{{"plain key", plain}, {"certificate identity", cert}} {
		sock, log := relay(tt.grant)
		front, methods := recordMethods(t, sock)
		if out, err := sshLogin(t, goPort, rg.user, front); err != nil || !strings.Contains(out, "logged-in") {
			t.Errorf("%s, plain publickey: login err=%v\n%s\nrelay log:\n%s", tt.name, err, out, log.String())
		}
		if m := methods(); len(m) == 0 || m[len(m)-1] != "publickey" {
			t.Errorf("%s: login methods signed %q, want publickey", tt.name, m)
		}
	}

	// The certificate as a file, only its plain key in the agent: OpenSSH
	// asks the plain key to sign the login that names the certificate.
	_, filePriv, _ := ed25519.GenerateKey(rand.Reader)
	fileSigner, _ := ssh.NewSignerFromKey(filePriv)
	fileCert := &ssh.Certificate{Key: fileSigner.PublicKey(), Serial: 2, CertType: ssh.UserCert, KeyId: "bot", ValidPrincipals: []string{rg.user}, ValidBefore: ssh.CertTimeInfinity}
	if err := fileCert.SignCert(rand.Reader, ca); err != nil {
		t.Fatal(err)
	}
	if err := rg.keyring.Add(agent.AddedKey{PrivateKey: filePriv}); err != nil {
		t.Fatal(err)
	}
	certFile := filepath.Join(shortDir(t), "key-cert.pub")
	if err := os.WriteFile(certFile, ssh.MarshalAuthorizedKey(fileCert), 0o600); err != nil {
		t.Fatal(err)
	}
	fileSock, fileLog := relay(fileSigner.PublicKey())
	if out, err := sshLogin(t, rg.port, rg.user, fileSock); err == nil {
		t.Errorf("the plain key logged in without its certificate:\n%s", out)
	}
	if out, err := sshLogin(t, rg.port, rg.user, fileSock, "-o", "CertificateFile="+certFile); err != nil || !strings.Contains(out, "logged-in") {
		t.Errorf("certificate as a file: login err=%v\n%s\nrelay log:\n%s", err, out, fileLog.String())
	}

	// The certificate identity, granted by its own fingerprint, asked to
	// sign a login naming its plain key: refused, the agent never asked.
	sock, log := relay(cert)
	c := dialRelay(t, sock)
	if r := agentAsk(t, c, signReq(cert.Marshal(), login(certKey.Marshal()))); r[0] != agentFailure {
		t.Errorf("a certificate signed a login for its plain key: %v\n%s", r, log.String())
	}
	if !strings.Contains(log.String(), "names another key") {
		t.Errorf("no refusal line for the cross-key login:\n%s", log.String())
	}
}
