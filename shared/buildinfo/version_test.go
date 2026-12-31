package buildinfo

import "testing"

func TestParseSemVerAndBuildMetadata(t *testing.T) {
	valid := []struct {
		raw   string
		major int
		minor int
		patch int
	}{
		{"3.0.0", 3, 0, 0},
		{"v3.2.1", 3, 2, 1},
		{"V3.2.1+git.abc123", 3, 2, 1},
		{"3.2", 3, 2, 0},
		{"3.2.0-rc.10+20261231", 3, 2, 0},
	}
	for _, tc := range valid {
		sv, ok := ParseSemVer(tc.raw)
		if !ok {
			t.Fatalf("expected %q to parse as SemVer", tc.raw)
		}
		if sv.Major != tc.major || sv.Minor != tc.minor || sv.Patch != tc.patch {
			t.Fatalf("ParseSemVer(%q) = %+v, want %d.%d.%d", tc.raw, sv, tc.major, tc.minor, tc.patch)
		}
	}

	invalid := []string{"", "dev", "unknown", "v3.2.x", "3..1", "3.2.0-", "3.2.0-rc..1", "-1.0.0"}
	for _, raw := range invalid {
		if IsValidSemVer(raw) {
			t.Fatalf("expected %q to be rejected as invalid SemVer", raw)
		}
	}
}

func TestCompareVersions(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"3.0.0", "v3.0.0", 0},
		{"3.0.0+build1", "3.0.0+build2", 0},
		{"3.0.0", "3.0.1", -1},
		{"3.2.0", "3.10.0", -1},
		{"3.2.0-rc.1", "3.2.0", -1},
		{"3.2.0-rc.2", "3.2.0-rc.10", -1},
		{"3.2.0-rc2", "3.2.0-rc10", -1},
		{"3.2.0-alpha.1", "3.2.0-alpha.beta", -1},
		{"3.2.0", "3.2.0-rc.1", 1},
		{"3.2.0-rc.1+abc", "3.2.0-rc.1+def", 0},
		{"dev", "dev", 0},
	}
	for _, tc := range cases {
		if got := CompareVersions(tc.a, tc.b); got != tc.want {
			t.Errorf("CompareVersions(%q, %q) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
	}
}

func TestTagVersion(t *testing.T) {
	if got := TagVersion("3.2.0"); got != "v3.2.0" {
		t.Fatalf("TagVersion(3.2.0) = %q", got)
	}
	if got := TagVersion("v3.2.0"); got != "v3.2.0" {
		t.Fatalf("TagVersion(v3.2.0) = %q", got)
	}
	if got := TagVersion(""); got != "" {
		t.Fatalf("TagVersion('') = %q", got)
	}
}
