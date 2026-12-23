package app

import (
	"net"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/luizomf/secret-proxy/internal/store"
)

// TestRigWebSocket: a real WebSocket server (the websockets library,
// which agrees to permessage-deflate when offered) gets the real value in
// the first message, at its pointer, only when that message is one plain
// text frame; no extension is agreed; its echoes, the longest past
// 64 KiB, come back scrubbed in whole frames.
func TestRigWebSocket(t *testing.T) {
	r := needRig(t, "ws")
	e := newTestEnv(t)
	const host = "ws.rig.proxytest.invalid"
	r.route(e, host, "ws")
	if err := (store.DirStore{Dir: e.storeDir}).Set("WS_KEY", realWS); err != nil {
		t.Fatal(err)
	}
	e.editConfig(t, func(c *Config) {
		c.Secrets = append(c.Secrets, Secret{Name: "WS_KEY", Placeholder: phWS, Hosts: []string{host}, WebSocket: []string{"/access_token"}})
	})
	e.located = append(e.located, realWS)
	msg := `{"type":"auth","access_token":"` + phWS + `","pad":1}`
	for i, tc := range []struct {
		name string
		send func(c net.Conn)
		swap bool
	}{
		{"text", func(c net.Conn) { c.Write(wsFrame(0x81, []byte(msg), true)) }, true},
		{"ping first", func(c net.Conn) { c.Write(wsFrame(0x89, []byte("p"), true)); c.Write(wsFrame(0x81, []byte(msg), true)) }, true},
		{"binary", func(c net.Conn) { c.Write(wsFrame(0x82, []byte(msg), true)) }, false},
		{"fragmented", func(c net.Conn) {
			c.Write(wsFrame(0x01, []byte(msg[:9]), true))
			c.Write(wsFrame(0x80, []byte(msg[9:]), true))
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			id := "ws" + strconv.Itoa(i)
			conn, br, resp := e.wsDialTo(t, host, "/ws", false, "X-Rig-Id: "+id)
			defer conn.Close()
			if resp.StatusCode != http.StatusSwitchingProtocols {
				t.Fatalf("status %d", resp.StatusCode)
			}
			if ext := resp.Header.Get("Sec-WebSocket-Extensions"); ext != "" {
				t.Errorf("extension agreed: %q", ext)
			}
			tc.send(conn)
			conn.SetDeadline(time.Now().Add(10 * time.Second))
			for {
				b0, echo, _, err := wsRead(br)
				if err != nil {
					t.Fatalf("echo: %v", err)
				}
				if b0&0x0f == 0xa { // the pong
					continue
				}
				if b0 != 0x81 || string(echo) != "echo:"+msg+strings.Repeat("x", 70000) {
					t.Errorf("echo frame %x, %d bytes; want the placeholder back, whole", b0, len(echo))
				}
				break
			}
			view := r.view("ws", id, 3*time.Second)
			if view == nil {
				t.Fatal("no line from the server")
			}
			want := phWS
			if tc.swap {
				want = realWS
			}
			if got := view["json.access_token"]; len(got) != 1 || got[0] != want {
				t.Errorf("the server read access_token %q, want %q", got, want)
			}
			if len(view["extensions"]) != 0 {
				t.Errorf("the server agreed to %v", view["extensions"])
			}
		})
	}
	// websocket_every: a later message (a re-auth) is swapped too.
	t.Run("every message", func(t *testing.T) {
		e.editConfig(t, func(c *Config) { c.secret("WS_KEY").WebSocketEvery = true })
		conn, br, resp := e.wsDialTo(t, host, "/ws", false, "X-Rig-Id: wsevery")
		defer conn.Close()
		if resp.StatusCode != http.StatusSwitchingProtocols {
			t.Fatalf("status %d", resp.StatusCode)
		}
		conn.SetDeadline(time.Now().Add(10 * time.Second))
		for range 2 {
			conn.Write(wsFrame(0x81, []byte(`{"type":"auth","access_token":"`+phWS+`"}`), true))
			if _, echo, _, err := wsRead(br); err != nil || strings.Contains(string(echo), realWS) {
				t.Fatalf("echo: %v (the real value must come back as the placeholder)", err)
			}
		}
		for _, id := range []string{"wsevery", "wsevery#2"} {
			view := r.view("ws", id, 3*time.Second)
			if got := view["json.access_token"]; len(got) != 1 || got[0] != realWS {
				t.Errorf("%s: the server read access_token %q, want the real value", id, got)
			}
		}
	})
}
