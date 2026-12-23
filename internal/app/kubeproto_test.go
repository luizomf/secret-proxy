package app

import (
	"errors"
	"net/http"
	"strings"
	"testing"
)

// kubeSecretBody is a v1 Secret as kubectl sends it in protobuf: name,
// then each data and stringData entry.
func kubeSecretBody(data, stringData [][2]string) []byte {
	meta := pbBytes(1, []byte("rig"))
	sec := pbBytes(1, meta)
	for _, e := range data {
		sec = append(sec, pbBytes(2, append(pbBytes(1, []byte(e[0])), pbBytes(2, []byte(e[1]))...))...)
	}
	sec = append(sec, pbBytes(3, []byte("Opaque"))...)
	for _, e := range stringData {
		sec = append(sec, pbBytes(4, append(pbBytes(1, []byte(e[0])), pbBytes(2, []byte(e[1]))...))...)
	}
	tm := append(pbBytes(1, []byte("v1")), pbBytes(2, []byte("Secret"))...)
	u := append(pbBytes(1, tm), pbBytes(2, sec)...)
	u = append(u, pbBytes(3, nil)...)
	u = append(u, pbBytes(4, nil)...)
	return append([]byte(kubeMagic), u...)
}

func TestFindKubeProto(t *testing.T) {
	s := &Secret{Name: "B64_KEY", Placeholder: phB64, JSONBase64: []string{"/data/token"}, JSON: []string{"/stringData/plain"}}
	const realV = "bk-REAL\x00\xff-value-longer-than-the-placeholder"
	tests := []struct {
		name          string
		body, want    []byte
		refused, none bool
	}{
		{
			"data", kubeSecretBody([][2]string{{"other", "x"}, {"token", phB64}}, nil),
			kubeSecretBody([][2]string{{"other", "x"}, {"token", realV}}, nil), false, false,
		},
		{
			"echo's newline", kubeSecretBody([][2]string{{"token", phB64 + "\n"}}, nil),
			kubeSecretBody([][2]string{{"token", realV + "\n"}}, nil), false, false,
		},
		{
			"stringData", kubeSecretBody(nil, [][2]string{{"plain", phB64}}),
			kubeSecretBody(nil, [][2]string{{"plain", realV}}), false, false,
		},
		{"undeclared key", kubeSecretBody([][2]string{{"else", phB64}}, nil), nil, false, true},
		{"inside a value", kubeSecretBody([][2]string{{"token", "X=" + phB64}}, nil), nil, true, false},
		{"key twice", kubeSecretBody([][2]string{{"token", phB64}, {"token", "y"}}, nil), nil, true, false},
		{"not a Secret", []byte(strings.Replace(string(kubeSecretBody([][2]string{{"token", phB64}}, nil)), "Secret", "Sekret", 1)), nil, false, true},
		{"cut short", kubeSecretBody([][2]string{{"token", phB64}}, nil)[:30], nil, false, true},
	}
	for _, tt := range tests {
		sites, err := findKubeProto(tt.body, s)
		var rf *refusal
		switch {
		case tt.refused != errors.As(err, &rf):
			t.Errorf("%s: %v", tt.name, err)
		case tt.none && len(sites) != 0, !tt.none && !tt.refused && len(sites) != 1:
			t.Errorf("%s: %d sites", tt.name, len(sites))
		case len(sites) == 1 && sites[0].put(realV) != string(tt.want):
			t.Errorf("%s: %q", tt.name, sites[0].put(realV))
		}
	}
}

func TestKubeJSONAnswers(t *testing.T) {
	for in, want := range map[string]string{
		"application/vnd.kubernetes.protobuf, */*":                        "*/*",
		"application/vnd.kubernetes.protobuf,application/json":            "application/json",
		"application/vnd.kubernetes.protobuf;as=Table;v=v1;g=meta.k8s.io": "application/json",
		"application/json": "application/json",
		"Application/Vnd.Kubernetes.Protobuf, application/json": "application/json", // media types ignore case
	} {
		h := http.Header{"Accept": {in}}
		c := &Config{Secrets: []Secret{{Name: "K", Hosts: []string{"k8s.example:443"}, JSONBase64: []string{"/data/k"}}}}
		if c.kubeJSONAnswers(h, "k8s.example", "443"); h.Get("Accept") != want {
			t.Errorf("%q: %q", in, h.Get("Accept"))
		}
	}
}

// Through the proxy: kubectl's protobuf create carries the realV value,
// and the answer is asked for in JSON.
func TestKubeProtoSwap(t *testing.T) {
	e := newTestEnv(t)
	e.withBase64(t)
	const realV = "bk-REAL+/B64value-0123456789"
	body := kubeSecretBody([][2]string{{"token", phB64}}, nil)
	code, _ := e.status("POST", "https://"+apiHost+"/api/v1/namespaces/default/secrets", map[string]string{
		"Content-Type": kubeProtoMedia, "Accept": kubeProtoMedia + ", application/json",
	}, string(body))
	s := e.allSeen()[0]
	if code != 200 || s.body != string(kubeSecretBody([][2]string{{"token", realV}}, nil)) || s.header.Get("Accept") != "application/json" {
		t.Errorf("status %d, Accept %q, body %q", code, s.header.Get("Accept"), s.body)
	}
}

// A stringData entry is text: a value that isn't UTF-8 is refused there,
// nothing sent, as in a JSON body; in data (bytes) it goes.
func TestKubeProtoStringDataUTF8(t *testing.T) {
	e := newTestEnv(t)
	e.store(t, "BIN_VAL", "bv-REAL\xff\xfe-binary")
	e.editConfig(t, func(c *Config) {
		c.Secrets = append(c.Secrets, Secret{Name: "BIN_VAL", Placeholder: phB64, Hosts: []string{apiHost}, JSONBase64: []string{"/data/token"}, JSON: []string{"/stringData/token"}})
	})
	hdr := map[string]string{"Content-Type": kubeProtoMedia}
	u := "https://" + apiHost + "/api/v1/namespaces/default/secrets"
	if code, out := e.status("POST", u, hdr, string(kubeSecretBody(nil, [][2]string{{"token", phB64}}))); code != http.StatusForbidden || len(e.allSeen()) != 0 || !strings.Contains(out, "UTF-8") {
		t.Errorf("stringData: %d, %d sent: %s", code, len(e.allSeen()), out)
	}
	if code, _ := e.status("POST", u, hdr, string(kubeSecretBody([][2]string{{"token", phB64}}, nil))); code != 200 || len(e.allSeen()) != 1 {
		t.Errorf("data: %d, %d sent", code, len(e.allSeen()))
	}
}
