package app

import (
	"strings"
	"testing"
)

func TestMultipartBoundary(t *testing.T) {
	for ct, want := range map[string]string{
		"multipart/form-data; boundary=------------------------d74496d66958873e": "------------------------d74496d66958873e",
		"multipart/form-data; boundary=----WebKitFormBoundaryAbC123":             "----WebKitFormBoundaryAbC123",
		"Multipart/Form-Data; boundary=b":                                        "b",
		`multipart/form-data; boundary="b"`:                                      "", // quoted: left to parsers that might not unquote
		"multipart/form-data; boundary=b; charset=utf-8":                         "",
		"multipart/form-data; boundary=a:b":                                      "",
		"multipart/form-data":                                                    "",
		"multipart/mixed; boundary=b":                                            "",
		"multipart/form-data; boundary=" + strings.Repeat("x", 71):               "",
	} {
		if got := multipartBoundary([]string{ct}); got != want {
			t.Errorf("multipartBoundary(%q) = %q, want %q", ct, got, want)
		}
	}
	if multipartBoundary([]string{"multipart/form-data; boundary=b", "multipart/form-data; boundary=c"}) != "" {
		t.Error("two Content-Types named a boundary")
	}
}

func TestFindMultipart(t *testing.T) {
	const ph = "PH-proxymanaged-1"
	field := func(name, v string) string {
		return "--b\r\nContent-Disposition: form-data; name=\"" + name + "\"\r\n\r\n" + v + "\r\n"
	}
	file := func(name, v string) string {
		return "--b\r\nContent-Disposition: form-data; name=\"" + name + "\"; filename=\"a.txt\"\r\nContent-Type: text/plain\r\n\r\n" + v + "\r\n"
	}
	const end = "--b--\r\n"
	tests := []struct {
		name, body string
		want       int
	}{
		{"one field", field("token", ph) + end, 1},
		{"among others", field("a", "1") + file("upload", "data") + field("token", ph) + end, 1},
		{"no CRLF after the close", field("token", ph) + "--b--", 1},
		{"text/plain", "--b\r\nContent-Disposition: form-data; name=\"token\"\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\n" + ph + "\r\n" + end, 1},
		{"header names in another case", "--b\r\ncontent-disposition: form-data; name=\"token\"\r\n\r\n" + ph + "\r\n" + end, 1},
		{"empty body", end, 0},
		{"undeclared field", field("note", ph) + end, 0},
		{"not the whole value", field("token", ph+"x") + end, 0},
		{"value with a line end", field("token", ph+"\r\n") + end, 0},
		{"field twice", field("token", ph) + field("token", "x") + end, 0},
		{"field twice, other case", field("token", ph) + field("Token", "x") + end, 0},
		{"a file of the same name", field("token", ph) + file("token", "x") + end, 0},
		{"in a file part", file("token", ph) + end, 0},
		{"in a file part with an empty filename", "--b\r\nContent-Disposition: form-data; name=\"token\"; filename=\"\"\r\n\r\n" + ph + "\r\n" + end, 0},
		{"another Content-Type", "--b\r\nContent-Disposition: form-data; name=\"token\"\r\nContent-Type: application/octet-stream\r\n\r\n" + ph + "\r\n" + end, 0},
		{"another charset", "--b\r\nContent-Disposition: form-data; name=\"token\"\r\nContent-Type: text/plain; charset=ibm037\r\n\r\n" + ph + "\r\n" + end, 0},
		{"Content-Transfer-Encoding", "--b\r\nContent-Disposition: form-data; name=\"token\"\r\nContent-Transfer-Encoding: 8bit\r\n\r\n" + ph + "\r\n" + end, 0},
		{"two Content-Dispositions", "--b\r\nContent-Disposition: form-data; name=\"x\"\r\nContent-Disposition: form-data; name=\"token\"\r\n\r\n" + ph + "\r\n" + end, 0},
		{"two Content-Types", "--b\r\nContent-Disposition: form-data; name=\"token\"\r\nContent-Type: text/plain\r\nContent-Type: text/plain\r\n\r\n" + ph + "\r\n" + end, 0},
		{"no Content-Disposition", "--b\r\nContent-Type: text/plain\r\n\r\n" + ph + "\r\n" + end, 0},
		{"folded header", "--b\r\nContent-Disposition: form-data;\r\n name=\"token\"\r\n\r\n" + ph + "\r\n" + end, 0},
		{"unquoted name", "--b\r\nContent-Disposition: form-data; name=token\r\n\r\n" + ph + "\r\n" + end, 0},
		{"name*", "--b\r\nContent-Disposition: form-data; name*=UTF-8''token\r\n\r\n" + ph + "\r\n" + end, 0},
		{"filename*", field("token", ph) + "--b\r\nContent-Disposition: form-data; name=\"f\"; filename*=UTF-8''a.txt\r\n\r\nx\r\n" + end, 0},
		{"escaped quote in a filename", field("token", ph) + "--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a\\\"; name=\\\"token\"\r\n\r\nx\r\n" + end, 0},
		{"semicolon in a name", "--b\r\nContent-Disposition: form-data; name=\"x; filename=a\"\r\n\r\n" + ph + "\r\n" + field("token", ph) + end, 0},
		{"another disposition type", "--b\r\nContent-Disposition: attachment; name=\"token\"\r\n\r\n" + ph + "\r\n" + end, 0},
		{"extra parameter", "--b\r\nContent-Disposition: form-data; name=\"token\"; x=\"1\"\r\n\r\n" + ph + "\r\n" + end, 0},
		{"nested multipart", field("token", ph) + "--b\r\nContent-Disposition: form-data; name=\"f\"\r\nContent-Type: multipart/mixed; boundary=c\r\n\r\n--c--\r\n" + end, 0},
		{"preamble", "hello\r\n" + field("token", ph) + end, 0},
		{"epilogue", field("token", ph) + end + "x", 0},
		{"no close", field("token", ph), 0},
		{"LF line ends", "--b\nContent-Disposition: form-data; name=\"token\"\n\n" + ph + "\n--b--\n", 0},
		{"space after the delimiter", "--b \r\nContent-Disposition: form-data; name=\"token\"\r\n\r\n" + ph + "\r\n" + end, 0},
		{"a delimiter behind a bare LF", field("token", ph) + file("f", "x\n--b\nContent-Disposition: form-data; name=\"token\"\n\nother") + end, 0},
		{"the boundary inside a value", field("token", ph) + field("a", "x--by") + end, 0},
		{"header block too big", "--b\r\nContent-Disposition: form-data; name=\"token\"\r\nContent-Type: text/plain; x=" + strings.Repeat("a", 9000) + "\r\n\r\n" + ph + "\r\n" + end, 0},
	}
	for _, tt := range tests {
		sites := findMultipart([]byte(tt.body), "b", []string{"token"}, ph)
		if len(sites) != tt.want {
			t.Errorf("%s: %d sites, want %d", tt.name, len(sites), tt.want)
			continue
		}
		for _, s := range sites {
			if got := tt.body[s.start:s.end]; got != ph {
				t.Errorf("%s: site holds %q", tt.name, got)
			}
		}
	}
	if occ, _ := occurrencesIn(strings.NewReader("--a--a--a"), []byte("--a--a"), 10); len(occ) != 2 {
		t.Errorf("occurrencesIn found %v of a self-overlapping boundary, want 2", occ)
	}
	if findMultipart([]byte(field("token", ph)+end), "b", nil, ph) != nil {
		t.Error("no declared names, yet sites")
	}
}
