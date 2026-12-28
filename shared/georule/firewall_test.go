package georule

import (
	"fmt"
	"net/url"
	"reflect"
	"strings"
	"testing"
)

func TestParsePortHoppingSpec_Valid(t *testing.T) {
	tests := []struct {
		name      string
		raw       string
		want      []PortRange
		canonical string
		colon     []string
		loon      string
		semicolon string
	}{
		{
			name:      "empty",
			raw:       "",
			want:      nil,
			canonical: "",
			colon:     nil,
			loon:      "",
			semicolon: "",
		},
		{
			name:      "whitespace only",
			raw:       "   \t\n ",
			want:      nil,
			canonical: "",
			colon:     nil,
			loon:      "",
			semicolon: "",
		},
		{
			name:      "single port",
			raw:       "5001",
			want:      []PortRange{{Start: 5001, End: 5001}},
			canonical: "5001",
			colon:     []string{"5001:5001"},
			loon:      "5001",
			semicolon: "5001",
		},
		{
			name:      "single range hyphen",
			raw:       "20000-30000",
			want:      []PortRange{{Start: 20000, End: 30000}},
			canonical: "20000-30000",
			colon:     []string{"20000:30000"},
			loon:      "20000:30000",
			semicolon: "20000-30000",
		},
		{
			name:      "single range colon",
			raw:       "20000:30000",
			want:      []PortRange{{Start: 20000, End: 30000}},
			canonical: "20000-30000",
			colon:     []string{"20000:30000"},
			loon:      "20000:30000",
			semicolon: "20000-30000",
		},
		{
			name:      "equal endpoints",
			raw:       "443-443",
			want:      []PortRange{{Start: 443, End: 443}},
			canonical: "443",
			colon:     []string{"443:443"},
			loon:      "443",
			semicolon: "443",
		},
		{
			name:      "multi unsorted with mixed delimiters and spaces",
			raw:       " 40000:45000 , 5001 ; 20000-30000 ",
			want:      []PortRange{{Start: 5001, End: 5001}, {Start: 20000, End: 30000}, {Start: 40000, End: 45000}},
			canonical: "5001,20000-30000,40000-45000",
			colon:     []string{"5001:5001", "20000:30000", "40000:45000"},
			loon:      "5001,20000:30000,40000:45000",
			semicolon: "5001;20000-30000;40000-45000",
		},
		{
			name:      "merge overlapping ranges",
			raw:       "20000-25000,22000-30000,24000-26000",
			want:      []PortRange{{Start: 20000, End: 30000}},
			canonical: "20000-30000",
			colon:     []string{"20000:30000"},
			loon:      "20000:30000",
			semicolon: "20000-30000",
		},
		{
			name:      "merge adjacent ranges",
			raw:       "20000-20010,20011-20020,20021",
			want:      []PortRange{{Start: 20000, End: 20021}},
			canonical: "20000-20021",
			colon:     []string{"20000:20021"},
			loon:      "20000:20021",
			semicolon: "20000-20021",
		},
		{
			name:      "boundary ports 1 and 65535",
			raw:       "1,65535",
			want:      []PortRange{{Start: 1, End: 1}, {Start: 65535, End: 65535}},
			canonical: "1,65535",
			colon:     []string{"1:1", "65535:65535"},
			loon:      "1,65535",
			semicolon: "1;65535",
		},
		{
			name:      "adjacent merge at uint16 max",
			raw:       "65534,65535",
			want:      []PortRange{{Start: 65534, End: 65535}},
			canonical: "65534-65535",
			colon:     []string{"65534:65535"},
			loon:      "65534:65535",
			semicolon: "65534-65535",
		},
		{
			name:      "more than 16 raw segments merged down to 1",
			raw:       buildAdjacentSegments(1000, 20),
			want:      []PortRange{{Start: 1000, End: 1019}},
			canonical: "1000-1019",
			colon:     []string{"1000:1019"},
			loon:      "1000:1019",
			semicolon: "1000-1019",
		},
		{
			name:      "exactly 16 merged segments",
			raw:       buildDisjointSegments(1000, MaxPortHoppingSegments),
			want:      expectedDisjoint(1000, MaxPortHoppingSegments),
			canonical: formatDisjoint(1000, MaxPortHoppingSegments, ","),
			colon:     expectedColonDisjoint(1000, MaxPortHoppingSegments),
			loon:      formatDisjoint(1000, MaxPortHoppingSegments, ","),
			semicolon: formatDisjoint(1000, MaxPortHoppingSegments, ";"),
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParsePortHoppingSpec(tc.raw)
			if err != nil {
				t.Fatalf("ParsePortHoppingSpec(%q) unexpected error: %v", tc.raw, err)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("ParsePortHoppingSpec(%q) = %+v, want %+v", tc.raw, got, tc.want)
			}
			if s := FormatPortHoppingSpec(got); s != tc.canonical {
				t.Fatalf("FormatPortHoppingSpec = %q, want %q", s, tc.canonical)
			}
			if c := FormatPortHoppingColon(got); !reflect.DeepEqual(c, tc.colon) {
				t.Fatalf("FormatPortHoppingColon = %+v, want %+v", c, tc.colon)
			}
			if l := FormatPortHoppingLoon(got); l != tc.loon {
				t.Fatalf("FormatPortHoppingLoon = %q, want %q", l, tc.loon)
			}
			if s := FormatPortHoppingSemicolon(got); s != tc.semicolon {
				t.Fatalf("FormatPortHoppingSemicolon = %q, want %q", s, tc.semicolon)
			}
		})
	}
}

func TestParsePortHoppingSpec_Invalid(t *testing.T) {
	invalid := []struct {
		name string
		raw  string
	}{
		{"trailing comma", "20000-30000,"},
		{"leading comma", ",20000-30000"},
		{"double comma", "20000-20010,,20020-20030"},
		{"trailing semicolon", "20000-30000;"},
		{"whitespace segment", "20000-20010, ,20020-20030"},
		{"reversed range", "30000-20000"},
		{"reversed colon range", "30000:20000"},
		{"port zero", "0"},
		{"range starts at zero", "0-100"},
		{"port 65536", "65536"},
		{"range ends at 65536", "65000-65536"},
		{"letters", "abc"},
		{"range with letters", "20000-abc"},
		{"double hyphen", "20000--30000"},
		{"triple range", "100-200-300"},
		{"mixed range delimiters", "100:200-300"},
		{"missing hi", "20000-"},
		{"missing lo", "-20000"},
		{"17 disjoint segments", buildDisjointSegments(1000, MaxPortHoppingSegments+1)},
		{"65 raw segments", buildAdjacentSegments(1000, 65)},
	}

	for _, tc := range invalid {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := ParsePortHoppingSpec(tc.raw); err == nil {
				t.Fatalf("ParsePortHoppingSpec(%q) succeeded with %+v, want error", tc.raw, got)
			}
		})
	}
}

func TestPortHoppingContainsOverlapsExclude(t *testing.T) {
	ranges := []PortRange{{Start: 20000, End: 20010}, {Start: 30000, End: 30000}}

	if !PortHoppingContains(ranges, 20000) || !PortHoppingContains(ranges, 20005) || !PortHoppingContains(ranges, 30000) {
		t.Fatal("expected contained ports to return true")
	}
	if PortHoppingContains(ranges, 19999) || PortHoppingContains(ranges, 20011) || PortHoppingContains(ranges, 29999) || PortHoppingContains(ranges, 0) || PortHoppingContains(ranges, 70000) {
		t.Fatal("expected non-contained ports to return false")
	}

	if !PortHoppingOverlaps(ranges, []PortRange{{Start: 20010, End: 20020}}) {
		t.Fatal("expected touching endpoint overlap to be true")
	}
	if !PortHoppingOverlaps(ranges, []PortRange{{Start: 30000, End: 30000}}) {
		t.Fatal("expected single-port overlap to be true")
	}
	if PortHoppingOverlaps(ranges, []PortRange{{Start: 20011, End: 29999}}) {
		t.Fatal("expected disjoint ranges not to overlap")
	}

	// Exclude middle of range
	got := ExcludeSinglePort([]PortRange{{Start: 20000, End: 20010}}, 20005)
	want := []PortRange{{Start: 20000, End: 20004}, {Start: 20006, End: 20010}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("exclude middle = %+v, want %+v", got, want)
	}
	// Exclude low endpoint
	got = ExcludeSinglePort([]PortRange{{Start: 20000, End: 20010}}, 20000)
	want = []PortRange{{Start: 20001, End: 20010}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("exclude lo = %+v, want %+v", got, want)
	}
	// Exclude high endpoint
	got = ExcludeSinglePort([]PortRange{{Start: 20000, End: 20010}}, 20010)
	want = []PortRange{{Start: 20000, End: 20009}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("exclude hi = %+v, want %+v", got, want)
	}
	// Exclude single-port segment completely
	got = ExcludeSinglePort([]PortRange{{Start: 5001, End: 5001}}, 5001)
	if len(got) != 0 {
		t.Fatalf("exclude sole single port = %+v, want empty", got)
	}
	// Exclude boundary port 65535
	got = ExcludeSinglePort([]PortRange{{Start: 65534, End: 65535}}, 65535)
	want = []PortRange{{Start: 65534, End: 65534}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("exclude 65535 = %+v, want %+v", got, want)
	}
	// Exclude absent port leaves unchanged
	got = ExcludeSinglePort(ranges, 12345)
	if !reflect.DeepEqual(got, ranges) {
		t.Fatalf("exclude absent = %+v, want %+v", got, ranges)
	}
}

func TestNormalizeHopIntervalSec(t *testing.T) {
	if got, err := NormalizeHopIntervalSec(0); err != nil || got != DefaultHopIntervalSec {
		t.Fatalf("NormalizeHopIntervalSec(0) = (%d, %v), want (%d, nil)", got, err, DefaultHopIntervalSec)
	}
	if got, err := NormalizeHopIntervalSec(MinHopIntervalSec); err != nil || got != MinHopIntervalSec {
		t.Fatalf("NormalizeHopIntervalSec(min) = (%d, %v)", got, err)
	}
	if got, err := NormalizeHopIntervalSec(MaxHopIntervalSec); err != nil || got != MaxHopIntervalSec {
		t.Fatalf("NormalizeHopIntervalSec(max) = (%d, %v)", got, err)
	}
	for _, bad := range []int{-1, 4, 601} {
		if _, err := NormalizeHopIntervalSec(bad); err == nil {
			t.Fatalf("NormalizeHopIntervalSec(%d) expected error", bad)
		}
	}
}

func TestSplitURIAuthorityPorts(t *testing.T) {
	tests := []struct {
		name        string
		rawURI      string
		wantClean   string
		wantPrimary int
		wantHopping string
		wantErr     bool
	}{
		{
			name:      "no scheme",
			rawURI:    "example.com:20000-30000",
			wantClean: "example.com:20000-30000",
		},
		{
			name:        "domain with range",
			rawURI:      "hysteria2://pw@example.com:20000-50000?sni=x#tag",
			wantClean:   "hysteria2://pw@example.com:20000?sni=x#tag",
			wantPrimary: 20000,
			wantHopping: "20000-50000",
		},
		{
			name:        "ipv4 with range and no query",
			rawURI:      "hy2://pw@1.2.3.4:20000-30000",
			wantClean:   "hy2://pw@1.2.3.4:20000",
			wantPrimary: 20000,
			wantHopping: "20000-30000",
		},
		{
			name:        "ipv6 bracketed with multi-range and slash",
			rawURI:      "hy2://pw@[::1]:40000-45000,20000-30000/?sni=x#tag",
			wantClean:   "hy2://pw@[::1]:20000/?sni=x#tag",
			wantPrimary: 20000,
			wantHopping: "20000-30000,40000-45000",
		},
		{
			name:        "userinfo containing at sign",
			rawURI:      "hy2://p@ss:w0rd@example.com:20000-30000,40000:45000?sni=x#t",
			wantClean:   "hy2://p@ss:w0rd@example.com:20000?sni=x#t",
			wantPrimary: 20000,
			wantHopping: "20000-30000,40000-45000",
		},
		{
			name:        "domain with colon range",
			rawURI:      "hy2://pw@example.com:20000:30000?sni=x",
			wantClean:   "hy2://pw@example.com:20000?sni=x",
			wantPrimary: 20000,
			wantHopping: "20000-30000",
		},
		{
			name:        "plain single port",
			rawURI:      "hy2://pw@example.com:443?sni=x#tag",
			wantClean:   "hy2://pw@example.com:443?sni=x#tag",
			wantPrimary: 443,
			wantHopping: "",
		},
		{
			name:        "ipv6 plain single port",
			rawURI:      "hy2://pw@[2001:db8::1]:8443/?sni=x",
			wantClean:   "hy2://pw@[2001:db8::1]:8443/?sni=x",
			wantPrimary: 8443,
			wantHopping: "",
		},
		{
			name:        "no port domain",
			rawURI:      "hy2://pw@example.com?sni=x#tag",
			wantClean:   "hy2://pw@example.com?sni=x#tag",
			wantPrimary: 0,
			wantHopping: "",
		},
		{
			name:        "no port ipv6",
			rawURI:      "hy2://pw@[2001:db8::1]?sni=x",
			wantClean:   "hy2://pw@[2001:db8::1]?sni=x",
			wantPrimary: 0,
			wantHopping: "",
		},
		{
			name:        "empty port after colon",
			rawURI:      "hy2://pw@example.com:?sni=x",
			wantClean:   "hy2://pw@example.com:?sni=x",
			wantPrimary: 0,
			wantHopping: "",
		},
		{
			name:    "invalid reversed range",
			rawURI:  "hy2://pw@example.com:30000-20000?sni=x",
			wantErr: true,
		},
		{
			name:    "invalid out of bounds range",
			rawURI:  "hy2://pw@example.com:20000-70000?sni=x",
			wantErr: true,
		},
		{
			name:    "invalid unclosed ipv6",
			rawURI:  "hy2://pw@[::1:20000-30000",
			wantErr: true,
		},
		{
			name:    "invalid plain port",
			rawURI:  "hy2://pw@example.com:99999?sni=x",
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			clean, primary, hopping, err := SplitURIAuthorityPorts(tc.rawURI)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("SplitURIAuthorityPorts(%q) expected error, got clean=%q primary=%d hopping=%q", tc.rawURI, clean, primary, hopping)
				}
				return
			}
			if err != nil {
				t.Fatalf("SplitURIAuthorityPorts(%q) unexpected error: %v", tc.rawURI, err)
			}
			if clean != tc.wantClean || primary != tc.wantPrimary || hopping != tc.wantHopping {
				t.Fatalf("SplitURIAuthorityPorts(%q) = (%q, %d, %q), want (%q, %d, %q)",
					tc.rawURI, clean, primary, hopping, tc.wantClean, tc.wantPrimary, tc.wantHopping)
			}
			if tc.wantHopping != "" {
				if _, err := url.Parse(clean); err != nil {
					t.Fatalf("url.Parse(clean=%q) failed: %v", clean, err)
				}
			}
		})
	}
}

func buildAdjacentSegments(start, count int) string {
	parts := make([]string, count)
	for i := 0; i < count; i++ {
		parts[i] = fmt.Sprintf("%d", start+i)
	}
	return strings.Join(parts, ",")
}

func buildDisjointSegments(start, count int) string {
	parts := make([]string, count)
	for i := 0; i < count; i++ {
		parts[i] = fmt.Sprintf("%d", start+i*2)
	}
	return strings.Join(parts, ",")
}

func expectedDisjoint(start, count int) []PortRange {
	out := make([]PortRange, count)
	for i := 0; i < count; i++ {
		p := uint16(start + i*2)
		out[i] = PortRange{Start: p, End: p}
	}
	return out
}

func expectedColonDisjoint(start, count int) []string {
	out := make([]string, count)
	for i := 0; i < count; i++ {
		p := start + i*2
		out[i] = fmt.Sprintf("%d:%d", p, p)
	}
	return out
}

func formatDisjoint(start, count int, sep string) string {
	parts := make([]string, count)
	for i := 0; i < count; i++ {
		parts[i] = fmt.Sprintf("%d", start+i*2)
	}
	return strings.Join(parts, sep)
}
