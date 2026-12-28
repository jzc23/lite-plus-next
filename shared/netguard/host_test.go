package netguard

import "testing"

func TestExtractHostOnly(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"https://Panel.Example.com:8443/api/agent/ws", "Panel.Example.com"},
		{"[2001:db8::1]:443", "2001:db8::1"},
		{"2001:db8::1", "2001:db8::1"},
		{"1.2.3.4:37572", "1.2.3.4"},
		{"  panel.example.com  ", "panel.example.com"},
	}
	for _, tc := range cases {
		if got := ExtractHostOnly(tc.in); got != tc.want {
			t.Fatalf("ExtractHostOnly(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestSanitizePanelHost(t *testing.T) {
	valid := []struct {
		in   string
		want string
	}{
		{"panel.example.com", "panel.example.com"},
		{"Panel.Example.COM:8443", "panel.example.com:8443"},
		{"203.0.113.10:443", "203.0.113.10:443"},
		{"2001:db8::1", "[2001:db8::1]"},
		{"[2001:db8::1]:8443", "[2001:db8::1]:8443"},
	}
	for _, tc := range valid {
		if got := SanitizePanelHost(tc.in); got != tc.want {
			t.Fatalf("SanitizePanelHost(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	invalid := []string{
		"",
		"localhost",
		"localhost:8080",
		"127.0.0.1",
		"127.0.0.1:8080",
		"::1",
		"0.0.0.0",
		"https://evil.example.com",
		"evil.com/path",
		"evil.com'$(id)'",
		"evil.com;whoami",
		"evil.com`id`",
		"evil.com&echo",
		"evil.com|cat",
		"evil.com:99999",
		"evil.com:0",
		"evil.com:abc",
		"-bad.example.com",
		"bad-.example.com",
		"bad..example.com",
	}
	for _, in := range invalid {
		if got := SanitizePanelHost(in); got != "" {
			t.Fatalf("SanitizePanelHost(%q) = %q, want empty", in, got)
		}
	}
}

func TestFormatURLHost(t *testing.T) {
	if got := FormatURLHost("2001:db8::1"); got != "[2001:db8::1]" {
		t.Fatalf("got %q", got)
	}
	if got := FormatURLHost("[2001:db8::1]:443"); got != "[2001:db8::1]:443" {
		t.Fatalf("got %q", got)
	}
	if got := FormatURLHost("panel.example.com:8443"); got != "panel.example.com:8443" {
		t.Fatalf("got %q", got)
	}
}
