package update

import (
	"fmt"
	"strconv"
	"strings"
)

// MaxVersionBytes bounds accepted version strings (initial value).
const MaxVersionBytes = 128

// Version is a parsed release version in MAJOR.MINOR.PATCH[-PRERELEASE] form.
// Release tags in scripts/build-version.sh use vMAJOR.MINOR.PATCH and strip the
// leading "v" when embedding the version into binaries and packages.
// A version with a prerelease suffix has lower precedence than the same
// MAJOR.MINOR.PATCH without one (for example 1.2.3-rc.1 < 1.2.3).
type Version struct {
	Major      uint64
	Minor      uint64
	Patch      uint64
	Prerelease []string
}

// String formats v back into canonical text.
func (v Version) String() string {
	base := fmt.Sprintf("%d.%d.%d", v.Major, v.Minor, v.Patch)
	if len(v.Prerelease) == 0 {
		return base
	}
	return base + "-" + strings.Join(v.Prerelease, ".")
}

// ParseVersion parses a canonical release version string without a leading "v".
// Development versions ("dev" and "0.0.0~dev.*") return ErrDevVersion.
func ParseVersion(raw string) (Version, error) {
	if len(raw) == 0 || len(raw) > MaxVersionBytes {
		return Version{}, fmt.Errorf("%w: empty or too long", ErrInvalidVersion)
	}
	if raw == "dev" || strings.HasPrefix(raw, "0.0.0~dev.") {
		return Version{}, ErrDevVersion
	}
	if strings.ContainsAny(raw, " \t\r\n+~") || strings.HasPrefix(raw, "v") {
		return Version{}, fmt.Errorf("%w: unexpected character or prefix", ErrInvalidVersion)
	}

	core, pre, hasPre := strings.Cut(raw, "-")
	parts := strings.Split(core, ".")
	if len(parts) != 3 {
		return Version{}, fmt.Errorf("%w: expected MAJOR.MINOR.PATCH", ErrInvalidVersion)
	}
	nums := [3]uint64{}
	for i, part := range parts {
		n, err := parseUintNoLeadingZero(part)
		if err != nil {
			return Version{}, fmt.Errorf("%w: %v", ErrInvalidVersion, err)
		}
		nums[i] = n
	}

	v := Version{
		Major: nums[0],
		Minor: nums[1],
		Patch: nums[2],
	}
	if hasPre {
		if pre == "" {
			return Version{}, fmt.Errorf("%w: empty prerelease", ErrInvalidVersion)
		}
		idents := strings.Split(pre, ".")
		for _, id := range idents {
			if err := validatePrereleaseIdent(id); err != nil {
				return Version{}, fmt.Errorf("%w: %v", ErrInvalidVersion, err)
			}
		}
		v.Prerelease = idents
	}
	return v, nil
}

// CompareVersions compares a and b using SemVer precedence. It returns -1 if
// a < b, 0 if a == b, and +1 if a > b.
func CompareVersions(a, b Version) int {
	if c := compareUint(a.Major, b.Major); c != 0 {
		return c
	}
	if c := compareUint(a.Minor, b.Minor); c != 0 {
		return c
	}
	if c := compareUint(a.Patch, b.Patch); c != 0 {
		return c
	}
	if len(a.Prerelease) == 0 && len(b.Prerelease) == 0 {
		return 0
	}
	// A prerelease version always sorts before the final release of the same core version.
	if len(a.Prerelease) == 0 {
		return 1
	}
	if len(b.Prerelease) == 0 {
		return -1
	}
	limit := min(len(a.Prerelease), len(b.Prerelease))
	for i := range limit {
		ai, bi := a.Prerelease[i], b.Prerelease[i]
		if ai == bi {
			continue
		}
		aNum, aIsNum := isDigits(ai)
		bNum, bIsNum := isDigits(bi)
		switch {
		case aIsNum && bIsNum:
			if c := compareUint(aNum, bNum); c != 0 {
				return c
			}
		case aIsNum:
			return -1
		case bIsNum:
			return 1
		case ai < bi:
			return -1
		default:
			return 1
		}
	}
	if len(a.Prerelease) < len(b.Prerelease) {
		return -1
	}
	if len(a.Prerelease) > len(b.Prerelease) {
		return 1
	}
	return 0
}

// CheckUpgrade verifies that candidate is strictly newer than current.
// Development versions are refused as either source or candidate (ADR-234).
func CheckUpgrade(current, candidate string) error {
	cur, err := ParseVersion(current)
	if err != nil {
		return err
	}
	next, err := ParseVersion(candidate)
	if err != nil {
		return err
	}
	if CompareVersions(next, cur) <= 0 {
		return ErrVersionNotNewer
	}
	return nil
}

func parseUintNoLeadingZero(s string) (uint64, error) {
	if s == "" || (len(s) > 1 && s[0] == '0') {
		return 0, fmt.Errorf("invalid numeric part")
	}
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return 0, fmt.Errorf("non-digit in numeric part")
		}
	}
	return strconv.ParseUint(s, 10, 64)
}

func validatePrereleaseIdent(id string) error {
	if id == "" {
		return fmt.Errorf("empty prerelease identifier")
	}
	allDigits := true
	for i := range len(id) {
		c := id[i]
		isDigit := c >= '0' && c <= '9'
		isAlpha := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
		if !isDigit && !isAlpha && c != '-' {
			return fmt.Errorf("invalid character in prerelease identifier")
		}
		if !isDigit {
			allDigits = false
		}
	}
	if allDigits && len(id) > 1 && id[0] == '0' {
		return fmt.Errorf("leading zero in numeric prerelease identifier")
	}
	return nil
}

func isDigits(id string) (uint64, bool) {
	for i := range len(id) {
		if id[i] < '0' || id[i] > '9' {
			return 0, false
		}
	}
	n, err := strconv.ParseUint(id, 10, 64)
	if err != nil {
		return 0, false
	}
	return n, true
}

func compareUint(a, b uint64) int {
	if a < b {
		return -1
	}
	if a > b {
		return 1
	}
	return 0
}
