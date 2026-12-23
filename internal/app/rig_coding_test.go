package app

import "testing"

// TestRigUnaskedEncoding: real nginx gzips an answer echoing the swapped
// Authorization whatever the request accepts, as some CDNs and
// appliances do. The proxy decodes and scrubs it: a Range request (sent
// as identity) and a plain one alike.
func TestRigUnaskedEncoding(t *testing.T) {
	r := needRig(t, "nginx")
	e := newTestEnv(t)
	const host = "nginx.rig.proxytest.invalid"
	r.route(e, host, "nginx")
	e.editConfig(t, func(c *Config) { c.Secrets[0].Hosts = append(c.Secrets[0].Hosts, host) })
	for _, rng := range []string{"", "bytes=0-"} {
		h := map[string]string{"Authorization": "Bearer " + ph, "Accept-Encoding": "identity"}
		if rng != "" {
			h["Range"] = rng
		}
		resp, body := e.do("GET", "https://"+host+"/unasked-gzip", h, "")
		if resp.StatusCode/100 != 2 || len(resp.Header.Values("Content-Encoding")) > 0 || body != "auth=Bearer "+ph+"\n" {
			t.Errorf("Range %q: %d %v %q, want the echo plain and scrubbed", rng, resp.StatusCode, resp.Header.Values("Content-Encoding"), clip(body))
		}
		noValue(t, "Range "+rng, body)
	}
}
