package app

import (
	"strings"
	"testing"
)

// TestRigCheckPOST: check on a gRPC API (grpcio), which no GET reaches
// auth on and which answers HTTP 200 either way, its verdict in
// grpc-status. A plain GET check fails; check_method POST with an empty
// gRPC message passes with the real key, and the keyless re-probe's
// UNAUTHENTICATED keeps the keyless warning quiet.
func TestRigCheckPOST(t *testing.T) {
	r := needRig(t, "grpc")
	e, state := doctorEnv(t, "/needkey")
	const host = "grpc.rig.proxytest.invalid"
	const key = "rig-grpc-key-not-a-secret" // testdata/rig/grpc/app.py
	const keyPh = "rg-proxymanagedRIGGRPC0000000000000"
	r.route(e, host, "grpc")
	e.store(t, "RIG_GRPC_KEY", key)
	e.editConfig(t, func(c *Config) {
		c.Secrets = append(c.Secrets, Secret{
			Name: "RIG_GRPC_KEY", Placeholder: keyPh, Hosts: []string{host}, Headers: []string{"Authorization"},
			CheckURL: "https://" + host + "/rig.Auth/Check",
		})
	})
	e.rebundle(t, r.caPEM())

	f := newFakeSys(t, "linux")
	if err := runCheck(state, e.cfgPath, []string{"RIG_GRPC_KEY"}, f.SysEnv); err == nil {
		t.Errorf("a GET check passed:\n%s", f.out)
	}

	e.editConfig(t, func(c *Config) {
		s := c.secret("RIG_GRPC_KEY")
		s.CheckMethod, s.CheckBody, s.CheckContentType = "POST", "\x00\x00\x00\x00\x00", "application/grpc"
	})
	f = newFakeSys(t, "linux")
	if err := runCheck(state, e.cfgPath, []string{"RIG_GRPC_KEY"}, f.SysEnv); err != nil {
		t.Fatalf("%v\n%s", err, f.out)
	}
	if out := f.out.String(); !strings.Contains(out, "RIG_GRPC_KEY: 200 OK, the proxy swapped the real value in") || strings.Contains(out, "warning") {
		t.Errorf("output:\n%s", out)
	}

	e.store(t, "RIG_GRPC_KEY", "rig-grpc-key-WRONG")
	e.proxy.forceReload()
	f = newFakeSys(t, "linux")
	err := runCheck(state, e.cfgPath, []string{"RIG_GRPC_KEY"}, f.SysEnv)
	if err == nil || !strings.Contains(f.out.String(), "grpc-status 16 UNAUTHENTICATED") || !strings.Contains(err.Error(), "secret-proxy set RIG_GRPC_KEY") {
		t.Errorf("wrong key: err %v\n%s", err, f.out)
	}
}
