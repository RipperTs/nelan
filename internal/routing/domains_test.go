package routing

import "testing"

func TestInternalZone(t *testing.T) {
	for domain, want := range map[string]string{
		"oa.example.com":       "example.com",
		"*.Oa.Example.com.":    "example.com",
		"example.com":          "example.com",
		"git.corp.example.cn":  "example.cn",
		"oa.example.com.cn":    "example.com.cn",
		"com.cn":               "",
		"*.com":                "",
		"com":                  "",
		"*":                    "",
		"":                     "",
		"printer.local":        "",
		"10.0.0.1":             "",
		"bad name.example.com": "",
		"-x.example.com":       "",
		"a..example.com":       "",
		"../../etc.example":    "",
	} {
		if got := InternalZone(domain); got != want {
			t.Errorf("InternalZone(%q) = %q, want %q", domain, got, want)
		}
	}
}

func TestParentZone(t *testing.T) {
	has := func(zone string) bool { return zone == "example.com" }
	for host, want := range map[string]string{
		"example.com":        "example.com",
		"a.b.Example.com.":   "example.com",
		"notexample.com":     "",
		"example.com.evil.x": "",
		"":                   "",
	} {
		if got := ParentZone(host, has); got != want {
			t.Errorf("ParentZone(%q) = %q, want %q", host, got, want)
		}
	}
}
