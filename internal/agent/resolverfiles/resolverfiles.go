// Package resolverfiles renders, verifies, records, and plans macOS
// /etc/resolver zone files (ADR-223).
package resolverfiles

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strings"

	"github.com/zed378/zedhub/internal/dnsconf"
)

const (
	// StateFileName is the backup record in the agent state directory (P4-07 section 18).
	StateFileName = "dns-backup.state"

	// MaxZones matches one base domain, MaxSplitRoutes, and two overlay reverse zones.
	MaxZones = 1 + dnsconf.MaxSplitRoutes + 2

	// MaxStateBytes bounds backup state decoding before JSON parsing (AB-04).
	MaxStateBytes = 16 << 10

	stateVersion = 1
	marker       = "# managed by zedhubd"
	// Fixed content keeps Owned an exact byte comparison (AB-17).
	renderedContent = marker + "\nnameserver 127.0.0.1\nport 5553\n"
)

var (
	// ErrInvalidZone reports a rejected DNS zone without echoing it (AB-21).
	ErrInvalidZone = errors.New("resolverfiles: invalid DNS zone")
	// ErrInvalidState reports a rejected backup state or plan input without echoing it (AB-21).
	ErrInvalidState = errors.New("resolverfiles: invalid backup state")
)

// Entry records one managed zone file and its lowercase SHA-256 hex digest.
type Entry struct {
	Zone   string `json:"zone"`
	SHA256 string `json:"sha256"`
}

type stateFile struct {
	Version int     `json:"version"`
	Zones   []Entry `json:"zones"`
}

// Changes describes the file actions selected by Plan without touching disk.
type Changes struct {
	Write     []string
	Delete    []string
	Conflicts []string
}

// Render returns the /etc/resolver file name and content for zone.
// dnsconf.ValidDomain restricts names to lowercase ASCII labels separated by
// single dots, so a name never carries a path separator, "..", or leading dot.
func Render(zone string) (name string, content []byte, err error) {
	if !dnsconf.ValidDomain(zone) {
		return "", nil, ErrInvalidZone
	}
	return zone, []byte(renderedContent), nil
}

// Owned reports whether content matches the exact bytes produced by Render.
func Owned(content []byte) bool {
	return string(content) == renderedContent
}

// Hash returns the lowercase hex SHA-256 digest of content.
func Hash(content []byte) string {
	sum := sha256.Sum256(content)
	return hex.EncodeToString(sum[:])
}

// EncodeState validates and serializes entries in canonical zone order.
func EncodeState(entries []Entry) ([]byte, error) {
	if len(entries) > MaxZones {
		return nil, ErrInvalidState
	}
	sorted := make([]Entry, len(entries))
	copy(sorted, entries)
	slices.SortFunc(sorted, func(a, b Entry) int { return strings.Compare(a.Zone, b.Zone) })
	for i, e := range sorted {
		if !validEntry(e) || (i > 0 && sorted[i-1].Zone == e.Zone) {
			return nil, ErrInvalidState
		}
	}
	data, err := json.Marshal(stateFile{Version: stateVersion, Zones: sorted})
	if err != nil || len(data) == 0 || len(data) > MaxStateBytes {
		return nil, ErrInvalidState
	}
	return data, nil
}

// DecodeState accepts only what EncodeState writes. The agent is the only writer,
// so every other form is damage or an edit (AB-04, AB-17).
func DecodeState(data []byte) ([]Entry, error) {
	if len(data) == 0 || len(data) > MaxStateBytes {
		return nil, ErrInvalidState
	}
	var file stateFile
	if err := json.Unmarshal(data, &file); err != nil {
		return nil, ErrInvalidState
	}
	canonical, err := EncodeState(file.Zones)
	if err != nil || !bytes.Equal(canonical, data) {
		return nil, ErrInvalidState
	}
	return file.Zones, nil
}

// Plan chooses which /etc/resolver files to write and delete. A file belongs to
// the agent when it has the current content or the recorded digest, which an older
// agent may have written. Any other file stays and is a conflict (AB-17).
func Plan(want []string, recorded []Entry, present map[string][]byte) (Changes, error) {
	if len(want) > MaxZones || len(recorded) > MaxZones {
		return Changes{}, ErrInvalidState
	}
	wantSet := make(map[string]struct{}, len(want))
	for _, z := range want {
		if !dnsconf.ValidDomain(z) {
			return Changes{}, ErrInvalidZone
		}
		wantSet[z] = struct{}{}
	}
	recMap := make(map[string]string, len(recorded))
	for _, e := range recorded {
		if !validEntry(e) {
			return Changes{}, ErrInvalidState
		}
		if _, dup := recMap[e.Zone]; dup {
			return Changes{}, ErrInvalidState
		}
		recMap[e.Zone] = e.SHA256
	}

	ours := func(zone string, content []byte) bool {
		return Owned(content) || recMap[zone] == Hash(content)
	}
	var out Changes
	for z := range wantSet {
		cur, exists := present[z]
		switch {
		case !exists:
			out.Write = append(out.Write, z)
		case Owned(cur):
		case ours(z, cur):
			out.Write = append(out.Write, z)
		default:
			out.Conflicts = append(out.Conflicts, z)
		}
	}
	for z := range recMap {
		cur, exists := present[z]
		if _, keep := wantSet[z]; keep || !exists {
			continue
		}
		if ours(z, cur) {
			out.Delete = append(out.Delete, z)
		} else {
			out.Conflicts = append(out.Conflicts, z)
		}
	}
	slices.Sort(out.Write)
	slices.Sort(out.Delete)
	slices.Sort(out.Conflicts)
	return out, nil
}

func validEntry(e Entry) bool {
	return dnsconf.ValidDomain(e.Zone) && isHex64Lower(e.SHA256)
}

func isHex64Lower(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}
