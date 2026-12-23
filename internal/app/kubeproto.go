package app

import (
	"encoding/binary"
	"fmt"
	"net/http"
	"slices"
	"strings"
)

// Kubernetes Secrets in protobuf. kubectl (1.36) sends a Secret it creates
// as application/vnd.kubernetes.protobuf: the magic "k8s\x00", then a
// runtime.Unknown whose raw field holds the v1.Secret, whose data and
// stringData are maps of key to raw bytes or text. A secret's json_base64
// pointers /data/KEY and json pointers /stringData/KEY name those entries
// there too, with the same rules: data swapped when the value is exactly
// the placeholder (or it and a "\n"), refused when it holds it otherwise;
// stringData when it is exactly the placeholder. The lengths around a
// swapped value are written again.
//
// Answers come as JSON instead: on a host where a secret that may go in
// a Secret is bound (Secret.storesBytes), the proxy drops protobuf from
// the request's Accept (kubectl takes either), so the scrub, which can't
// rewrite protobuf lengths, reads JSON.

const (
	kubeProtoMedia = "application/vnd.kubernetes.protobuf"
	mediaKubeProto = "kubeproto" // bodyMedia's name for it
	kubeMagic      = "k8s\x00"
)

// pbField is one field of a protobuf message: its number, wire type, the
// bytes of the whole field, and a length-delimited one's payload.
type pbField struct {
	num, typ int
	raw, val []byte
}

// pbFields splits a protobuf message into its fields; ok is false for
// anything but well-formed fields (groups included).
func pbFields(b []byte) (out []pbField, ok bool) {
	for len(b) > 0 {
		var f pbField
		if f, b, ok = pbNext(b); !ok {
			return nil, false
		}
		out = append(out, f)
	}
	return out, true
}

// pbNext is b's first field and the rest after it, ok false when it
// isn't a well-formed one (a group included). It allocates nothing: a
// message of a million tiny fields is walked in place.
func pbNext(b []byte) (f pbField, rest []byte, ok bool) {
	tag, n := binary.Uvarint(b)
	if n <= 0 || tag>>3 == 0 || tag>>3 > 1<<29-1 { // protobuf's largest field number
		return pbField{}, nil, false
	}
	f = pbField{num: int(tag >> 3), typ: int(tag & 7)}
	size := n
	switch f.typ {
	case 0:
		_, m := binary.Uvarint(b[n:])
		if m <= 0 {
			return pbField{}, nil, false
		}
		size += m
	case 1:
		size += 8
	case 5:
		size += 4
	case 2:
		l, m := binary.Uvarint(b[n:])
		if m <= 0 || l > uint64(len(b)-n-m) { //nolint:gosec // G115: len(b)-n-m is never negative here
			return pbField{}, nil, false
		}
		f.val = b[n+m : n+m+int(l)] //nolint:gosec // G115: l is at most len(b), checked above
		size += m + len(f.val)
	default:
		return pbField{}, nil, false
	}
	if size > len(b) {
		return pbField{}, nil, false
	}
	f.raw = b[:size]
	return f, b[size:], true
}

// pbBytes is a length-delimited field num holding v.
func pbBytes(num int, v []byte) []byte {
	b := binary.AppendUvarint(nil, uint64(num)<<3|2) //nolint:gosec // G115: a field number, positive
	b = binary.AppendUvarint(b, uint64(len(v)))
	return append(b, v...)
}

// kubeSecret is a protobuf Secret body read apart: the Unknown's fields,
// the index of its raw field, and the Secret's fields.
type kubeSecret struct {
	unknown []pbField
	rawAt   int
	secret  []pbField
}

// readKubeSecret reads body as a v1 Secret in Kubernetes protobuf, or
// fails (another kind, or not that).
func readKubeSecret(body []byte) (*kubeSecret, bool) {
	rest, ok := strings.CutPrefix(string(body), kubeMagic)
	if !ok {
		return nil, false
	}
	u, ok := pbFields([]byte(rest))
	if !ok {
		return nil, false
	}
	k := &kubeSecret{unknown: u, rawAt: -1}
	var apiVersion, kind string
	for i, f := range u {
		switch {
		case f.num == 1 && f.typ == 2:
			tm, ok := pbFields(f.val)
			if !ok {
				return nil, false
			}
			for _, t := range tm {
				switch {
				case t.num == 1 && t.typ == 2:
					apiVersion = string(t.val)
				case t.num == 2 && t.typ == 2:
					kind = string(t.val)
				}
			}
		case f.num == 2 && f.typ == 2 && k.rawAt < 0:
			k.rawAt = i
		case f.num == 2, f.num == 3 && len(f.val) > 0: // two raws, or a contentEncoding
			return nil, false
		}
	}
	if apiVersion != "v1" || kind != "Secret" || k.rawAt < 0 {
		return nil, false
	}
	if k.secret, ok = pbFields(u[k.rawAt].val); !ok {
		return nil, false
	}
	return k, true
}

// kubeEntry is one entry of a Secret's data (2) or stringData (4) map.
type kubeEntry struct {
	field    int // index into kubeSecret.secret
	key, val string
}

// entries lists the Secret's map entries (ok false: a malformed one).
func (k *kubeSecret) entries() ([]kubeEntry, bool) {
	var out []kubeEntry
	for i, f := range k.secret {
		if f.num != 2 && f.num != 4 {
			continue
		}
		if f.typ != 2 {
			return nil, false
		}
		ef, ok := pbFields(f.val)
		if !ok {
			return nil, false
		}
		e := kubeEntry{field: i}
		for _, x := range ef {
			switch {
			case x.num == 1 && x.typ == 2:
				e.key = string(x.val)
			case x.num == 2 && x.typ == 2:
				e.val = string(x.val)
			default:
				return nil, false
			}
		}
		out = append(out, e)
	}
	return out, true
}

// encode is the body with the entries at fields swapped to the values
// vals gives them.
func (k *kubeSecret) encode(vals map[int]string, keys map[int]string) []byte {
	var sec []byte
	for i, f := range k.secret {
		if v, ok := vals[i]; ok {
			sec = append(sec, pbBytes(f.num, append(pbBytes(1, []byte(keys[i])), pbBytes(2, []byte(v))...))...)
			continue
		}
		sec = append(sec, f.raw...)
	}
	out := []byte(kubeMagic)
	for i, f := range k.unknown {
		if i == k.rawAt {
			out = append(out, pbBytes(2, sec)...)
			continue
		}
		out = append(out, f.raw...)
	}
	return out
}

// mapKey is the map key a pointer /<field>/<key> names in a Secret, or "".
func mapKey(p, field string) string {
	key, ok := strings.CutPrefix(p, "/"+field+"/")
	if !ok || strings.Contains(key, "/") {
		return ""
	}
	return strings.NewReplacer("~1", "/", "~0", "~").Replace(key)
}

// findKubeProto finds secret s's placeholder in a protobuf Secret body at
// its /data/KEY (json_base64) and /stringData/KEY (json) pointers: one
// site, the whole body, written again with the real value in each. Its
// form is formKubeString when a stringData entry is among them: text,
// which the real value must then be.
func findKubeProto(body []byte, s *Secret) ([]b64Site, error) {
	var dataKeys, strKeys []string
	for _, p := range s.JSONBase64 {
		if k := mapKey(p, "data"); k != "" {
			dataKeys = append(dataKeys, k)
		}
	}
	for _, p := range s.JSON {
		if k := mapKey(p, "stringData"); k != "" {
			strKeys = append(strKeys, k)
		}
	}
	if len(dataKeys)+len(strKeys) == 0 {
		return nil, nil
	}
	k, ok := readKubeSecret(body)
	if !ok {
		return nil, nil
	}
	ents, ok := k.entries()
	if !ok {
		return nil, nil
	}
	refuse := func(why string) error {
		return &refusal{fmt.Sprintf("%s placeholder in a Kubernetes Secret's data, %s; nothing sent", s.Name, why), s.Name + " placeholder in a Secret it can't swap"}
	}
	count := map[[2]any]int{}
	for _, e := range ents {
		count[[2]any{k.secret[e.field].num, e.key}]++
	}
	nl := map[int]string{}
	keys := map[int]string{}
	form := formBase64
	for _, e := range ents {
		num := k.secret[e.field].num
		var match bool
		switch {
		case num == 2 && slices.Contains(dataKeys, e.key) && strings.Contains(e.val, s.Placeholder):
			match = true
			switch e.val {
			case s.Placeholder:
			case s.Placeholder + "\n":
				nl[e.field] = "\n"
			default:
				return nil, refuse("not the whole value: send the placeholder alone, an echo's trailing newline allowed")
			}
		case num == 4 && slices.Contains(strKeys, e.key) && e.val == s.Placeholder:
			match, form = true, formKubeString
		}
		if !match {
			continue
		}
		if count[[2]any{num, e.key}] != 1 {
			return nil, refuse("its key given twice")
		}
		keys[e.field] = e.key
		if _, ok := nl[e.field]; !ok {
			nl[e.field] = ""
		}
	}
	if len(keys) == 0 {
		return nil, nil
	}
	put := func(val string) string {
		vals := map[int]string{}
		for i, n := range nl {
			vals[i] = val + n
		}
		return string(k.encode(vals, keys))
	}
	return []b64Site{{site{start: 0, end: len(body), put: put, enc: plainEnc}, form}}, nil
}

// kubeJSONAnswers drops Kubernetes protobuf from the Accept header of a
// request to host:port where a json_base64 secret is bound: the apiserver
// then answers JSON, which the scrub can rewrite.
func (c *Config) kubeJSONAnswers(h http.Header, host, port string) {
	vs := h.Values("Accept")
	isProto := func(v string) bool { return strings.Contains(strings.ToLower(v), kubeProtoMedia) } // media types ignore case
	if !c.storesBytes(host, port) || !slices.ContainsFunc(vs, isProto) {
		return
	}
	var keep []string
	for _, v := range vs {
		for part := range strings.SplitSeq(v, ",") {
			if p := strings.TrimSpace(part); p != "" && !isProto(p) {
				keep = append(keep, p)
			}
		}
	}
	if len(keep) == 0 {
		keep = []string{"application/json"}
	}
	h.Set("Accept", strings.Join(keep, ", "))
}

// storesBytes reports whether a secret that may be put into a
// Kubernetes Secret (Secret.storesBytes) is bound to host:port.
func (c *Config) storesBytes(host, port string) bool {
	return slices.ContainsFunc(c.Secrets, func(s Secret) bool { return s.storesBytes() && s.boundTo(host, port) })
}
