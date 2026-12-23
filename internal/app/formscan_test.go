package app

import (
	"io"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// checkFormAgainstParams holds findFormFrom to formBody plus findParams,
// what form bodies were read with: the same sites (findFormFrom also
// gives up on a name past formNameMax).
func checkFormAgainstParams(t *testing.T, body string, names []string, ph string) {
	t.Helper()
	key := func(ss []site) []string {
		var out []string
		for _, s := range ss {
			out = append(out, strconv.Itoa(s.start)+":"+strconv.Itoa(s.end))
		}
		slices.Sort(out)
		return out
	}
	var want []site
	if formBody([]byte(body)) {
		want = findParams(body, names, ph)
	}
	got := findFormFrom(strings.NewReader(body), names, ph)
	if !slices.Equal(key(got), key(want)) && len(body) < formNameMax {
		t.Fatalf("%q %v: sites %v, findParams %v", body, names, key(got), key(want))
	}
}

func formSeeds() []string {
	return []string{
		"client_secret=" + phLoc,
		"a=1&client_secret=" + phLoc + "&b=2",
		"client_secret=" + phLoc + "&client_secret=x",
		"client_secret=" + phLoc + "&CLIENT_SECRET=x",
		"client%5Fsecret=" + phLoc,
		"client_secret=" + strings.Replace(phLoc, "k", "%6B", 1),
		"client_secret=" + phLoc + "=x",
		"client_secret",
		"&&client_secret=" + phLoc + "&",
		"+client_secret=x&client_secret=" + phLoc,
		"client_secret=" + phLoc + "%",
		"client_secret=" + phLoc + "%zz",
		"client_secret=" + phLoc + ";a=1",
		`{"client_secret":"` + phLoc + `"}`,
		"",
		"api+key=" + phLoc,
	}
}

func TestFindFormAgainstParams(t *testing.T) {
	for _, b := range formSeeds() {
		checkFormAgainstParams(t, b, []string{"client_secret", "api key"}, phLoc)
	}
	if s := findFormFrom(strings.NewReader(strings.Repeat("k", formNameMax+1)+"=1&client_secret="+phLoc), []string{"client_secret"}, phLoc); s != nil {
		t.Errorf("a name past formNameMax: %v", s)
	}
}

func FuzzFindForm(f *testing.F) {
	for _, b := range formSeeds() {
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, body string) {
		checkFormAgainstParams(t, body, []string{"client_secret", "api key"}, phLoc)
	})
}

// A form body of 64 MiB costs findFormFrom a buffer, not the body.
func TestFindFormStreams(t *testing.T) {
	const big = 64 << 20
	r := io.MultiReader(strings.NewReader("blob="), io.LimitReader(repeatReader('A'), big), strings.NewReader("&client_secret="+phLoc))
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	sites := findFormFrom(r, []string{"client_secret"}, phLoc)
	runtime.ReadMemStats(&after)
	if len(sites) != 1 || sites[0].start != big+len("blob=&client_secret=") {
		t.Fatalf("sites %v", sites)
	}
	if grew := after.TotalAlloc - before.TotalAlloc; grew > 8<<20 {
		t.Errorf("allocated %d bytes reading a 64 MiB field", grew)
	}
}

// formBody, the oracle findFormFrom is held to (with findParams), is how
// form bodies were checked before it: strictly form-encoded, only the
// characters a form encoder writes, every escape whole.
func formBody(body []byte) bool {
	for i := 0; i < len(body); i++ {
		c := body[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', strings.IndexByte("-._~*+&=", c) >= 0:
		case c == '%' && i+2 < len(body) && isHex(body[i+1]) && isHex(body[i+2]):
			i += 2
		default:
			return false
		}
	}
	return true
}
