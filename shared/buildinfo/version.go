package buildinfo

import (
	"strconv"
	"strings"
)

// DefaultVersion is the fallback build version when not overridden by -ldflags.
const DefaultVersion = "3.0.0"

// Version and Commit are injected at build time via -ldflags:
// -X github.com/lite-plus/lite-plus-next/shared/buildinfo.Version=3.2.0
// -X github.com/lite-plus/lite-plus-next/shared/buildinfo.Commit=<git_sha>
var (
	Version = DefaultVersion
	Commit  = ""
)

// SemVer represents a parsed Semantic Version 2.0.0 value (ignoring +build metadata per SemVer §10).
type SemVer struct {
	Major      int
	Minor      int
	Patch      int
	PreRelease []string
}

// NormalizeVersion strips any leading "v"/"V" prefix and whitespace.
func NormalizeVersion(v string) string {
	v = strings.TrimSpace(v)
	v = strings.TrimPrefix(v, "v")
	v = strings.TrimPrefix(v, "V")
	return v
}

// TagVersion returns the canonical release tag format with a leading "v" (e.g. "v3.2.0").
func TagVersion(v string) string {
	norm := NormalizeVersion(v)
	if norm == "" {
		return ""
	}
	return "v" + norm
}

// ParseSemVer parses a SemVer 2.0.0 string (major[.minor[.patch]][-prerelease][+build]).
// Returns (zero, false) for empty or non-numeric strings such as "dev" or "unknown".
func ParseSemVer(raw string) (SemVer, bool) {
	norm := NormalizeVersion(raw)
	if norm == "" {
		return SemVer{}, false
	}
	// SemVer §10: build metadata MUST be ignored when determining version precedence.
	coreAndPre, _, _ := strings.Cut(norm, "+")
	core, preRaw, hasPre := strings.Cut(coreAndPre, "-")
	parts := strings.Split(core, ".")
	if len(parts) < 1 || len(parts) > 3 {
		return SemVer{}, false
	}
	nums := [3]int{}
	for i := 0; i < len(parts); i++ {
		if parts[i] == "" {
			return SemVer{}, false
		}
		n, err := strconv.Atoi(parts[i])
		if err != nil || n < 0 {
			return SemVer{}, false
		}
		nums[i] = n
	}
	var pre []string
	if hasPre {
		if preRaw == "" {
			return SemVer{}, false
		}
		pre = strings.Split(preRaw, ".")
		for _, id := range pre {
			if id == "" {
				return SemVer{}, false
			}
		}
	}
	return SemVer{
		Major:      nums[0],
		Minor:      nums[1],
		Patch:      nums[2],
		PreRelease: pre,
	}, true
}

// IsValidSemVer reports whether v parses as a valid SemVer 2.0.0 string.
func IsValidSemVer(v string) bool {
	_, ok := ParseSemVer(v)
	return ok
}

// CompareVersions compares two semantic version strings per SemVer 2.0.0 precedence rules.
// Returns -1 if a < b, 0 if a == b, and +1 if a > b.
// Pre-release identifiers are compared numerically when both are pure digits (e.g. rc.2 < rc.10, rc2 < rc10).
// If either string is not valid SemVer, falls back to exact normalized equality or lexical ordering.
func CompareVersions(a, b string) int {
	na := NormalizeVersion(a)
	nb := NormalizeVersion(b)
	if na == nb {
		return 0
	}
	sa, okA := ParseSemVer(na)
	sb, okB := ParseSemVer(nb)
	if !okA || !okB {
		// Never silently treat invalid strings like "dev" as 0.0.0.
		if na < nb {
			return -1
		}
		return 1
	}
	if sa.Major != sb.Major {
		return cmpInt(sa.Major, sb.Major)
	}
	if sa.Minor != sb.Minor {
		return cmpInt(sa.Minor, sb.Minor)
	}
	if sa.Patch != sb.Patch {
		return cmpInt(sa.Patch, sb.Patch)
	}
	// SemVer §11.3: a normal version has higher precedence than a pre-release version.
	if len(sa.PreRelease) == 0 && len(sb.PreRelease) == 0 {
		return 0
	}
	if len(sa.PreRelease) == 0 {
		return 1
	}
	if len(sb.PreRelease) == 0 {
		return -1
	}
	minLen := len(sa.PreRelease)
	if len(sb.PreRelease) < minLen {
		minLen = len(sb.PreRelease)
	}
	for i := 0; i < minLen; i++ {
		if c := comparePreID(sa.PreRelease[i], sb.PreRelease[i]); c != 0 {
			return c
		}
	}
	return cmpInt(len(sa.PreRelease), len(sb.PreRelease))
}

func comparePreID(a, b string) int {
	if a == b {
		return 0
	}
	na, errA := strconv.Atoi(a)
	nb, errB := strconv.Atoi(b)
	if errA == nil && errB == nil {
		return cmpInt(na, nb)
	}
	if errA == nil {
		// SemVer §11.4.3: numeric identifiers always have lower precedence than non-numeric.
		return -1
	}
	if errB == nil {
		return 1
	}
	// Natural comparison for alphanumeric tokens with trailing numbers (e.g. rc2 < rc10).
	pa, da, hasA := splitAlphaNum(a)
	pb, db, hasB := splitAlphaNum(b)
	if hasA && hasB && pa == pb {
		return cmpInt(da, db)
	}
	if a < b {
		return -1
	}
	return 1
}

func splitAlphaNum(s string) (string, int, bool) {
	i := len(s)
	for i > 0 && s[i-1] >= '0' && s[i-1] <= '9' {
		i--
	}
	if i == len(s) || i == 0 {
		return "", 0, false
	}
	n, err := strconv.Atoi(s[i:])
	if err != nil {
		return "", 0, false
	}
	return s[:i], n, true
}

func cmpInt(a, b int) int {
	if a < b {
		return -1
	}
	if a > b {
		return 1
	}
	return 0
}
