//go:build linux

package hostdns

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"strconv"
	"strings"
	"unicode/utf8"
)

var errBackupState = errors.New("host dns backup state invalid")

const (
	stateVersion         = 1
	maxStateBytes        = 32 << 10
	maxOriginalBytes     = 16 << 10
	maxPreviousResolvers = 8
	maxInterfaceLen      = 15
	maxDomainLen         = 253
	maxLabelLen          = 63
	managedMarker        = "# managed by zedhubd"
)

type resolvedStateRecord struct {
	Method    Mode   `json:"method"`
	Interface string `json:"interface"`
	BootID    string `json:"boot_id"`
}

type fileStateRecord struct {
	Version         int    `json:"version"`
	Method          Mode   `json:"method"`
	Interface       string `json:"interface"`
	Listen          string `json:"listen"`
	BootID          string `json:"boot_id"`
	OriginalMode    uint32 `json:"original_mode"`
	OriginalUID     uint32 `json:"original_uid"`
	OriginalGID     uint32 `json:"original_gid"`
	OriginalSHA256  string `json:"original_sha256"`
	InstalledSHA256 string `json:"installed_sha256"`
	OriginalContent string `json:"original_content"`
}

type stateRecord struct {
	version         int
	method          Mode
	ifname          string
	listen          string
	bootID          string
	originalMode    uint32
	originalUID     uint32
	originalGID     uint32
	originalSHA256  string
	installedSHA256 string
	originalContent []byte
}

func validateConfig(cfg Config) error {
	if !validInterfaceName(cfg.Interface) {
		return errInvalidConfig
	}
	if !validLoopbackListen(cfg.Listen) {
		return errInvalidConfig
	}
	for _, d := range cfg.Domains {
		if !validRoutingDomain(d) {
			return errInvalidConfig
		}
	}
	return nil
}

func validInterfaceName(s string) bool {
	if len(s) == 0 || len(s) > maxInterfaceLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isAlphaNum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		if i == 0 && !isAlphaNum {
			return false
		}
		if !isAlphaNum && c != '_' && c != '-' && c != '.' {
			return false
		}
	}
	return true
}

func validLoopbackListen(ap netip.AddrPort) bool {
	if !ap.IsValid() || ap.Port() == 0 {
		return false
	}
	addr := ap.Addr()
	if addr.Zone() != "" || addr.Is4In6() || !addr.IsLoopback() {
		return false
	}
	return true
}

func validRoutingDomain(s string) bool {
	if s == "." {
		return true
	}
	if len(s) == 0 || len(s) > maxDomainLen {
		return false
	}
	if strings.HasPrefix(s, "~") || strings.HasPrefix(s, ".") || strings.HasSuffix(s, ".") {
		return false
	}
	labels := strings.Split(s, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > maxLabelLen {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			ok := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-'
			if !ok {
				return false
			}
		}
	}
	return true
}

func normalizeDomains(domains []string) []string {
	if len(domains) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(domains))
	out := make([]string, 0, len(domains))
	for _, d := range domains {
		if _, dup := seen[d]; dup {
			continue
		}
		seen[d] = struct{}{}
		out = append(out, d)
	}
	return out
}

func stripComment(line string) string {
	if i := strings.IndexAny(line, "#;"); i >= 0 {
		line = line[:i]
	}
	return strings.TrimSpace(line)
}

func hasManagedMarker(data []byte) bool {
	first, _, _ := strings.Cut(string(data), "\n")
	return strings.TrimRight(first, "\r") == managedMarker
}

func parsePreviousResolvers(data []byte, own netip.AddrPort) []netip.AddrPort {
	var ownNorm netip.AddrPort
	hasOwn := own.IsValid()
	if hasOwn {
		ownNorm = netip.AddrPortFrom(own.Addr().Unmap(), own.Port())
	}
	var out []netip.AddrPort
	seen := make(map[netip.AddrPort]struct{}, maxPreviousResolvers)
	lines := strings.Split(string(data), "\n")
	for _, raw := range lines {
		line := stripComment(strings.TrimRight(raw, "\r"))
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 2 || fields[0] != "nameserver" {
			continue
		}
		addr, err := netip.ParseAddr(fields[1])
		if err != nil {
			continue
		}
		if addr.Zone() != "" || addr.Is4In6() || addr.IsUnspecified() || addr.IsMulticast() {
			continue
		}
		ap := netip.AddrPortFrom(addr.Unmap(), 53)
		if hasOwn && ap == ownNorm {
			continue
		}
		if _, dup := seen[ap]; dup {
			continue
		}
		seen[ap] = struct{}{}
		out = append(out, ap)
		if len(out) == maxPreviousResolvers {
			break
		}
	}
	return out
}

// renderResolvConf builds the managed resolv.conf keeping only safe options
// (ndots, timeout, attempts, edns0) and any existing search/domain line.
// trust-ad is intentionally dropped (ADR-209).
func renderResolvConf(original []byte, listen netip.Addr) []byte {
	var (
		searchLine  string
		hasNdots    bool
		ndots       int
		hasTimeout  bool
		timeout     int
		hasAttempts bool
		attempts    int
		hasEDNS0    bool
	)
	lines := strings.Split(string(original), "\n")
	for _, raw := range lines {
		line := stripComment(strings.TrimRight(raw, "\r"))
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		switch fields[0] {
		case "search", "domain":
			valid := true
			for _, tok := range fields[1:] {
				if !validSearchToken(tok) {
					valid = false
					break
				}
			}
			if valid {
				searchLine = strings.Join(fields, " ")
			}
		case "options":
			for _, tok := range fields[1:] {
				switch {
				case tok == "edns0":
					hasEDNS0 = true
				case strings.HasPrefix(tok, "ndots:"):
					if n, ok := parseOptionUint(tok[len("ndots:"):], 0, 15); ok {
						ndots = n
						hasNdots = true
					}
				case strings.HasPrefix(tok, "timeout:"):
					if n, ok := parseOptionUint(tok[len("timeout:"):], 1, 30); ok {
						timeout = n
						hasTimeout = true
					}
				case strings.HasPrefix(tok, "attempts:"):
					if n, ok := parseOptionUint(tok[len("attempts:"):], 1, 5); ok {
						attempts = n
						hasAttempts = true
					}
				}
			}
		}
	}

	var buf strings.Builder
	buf.WriteString(managedMarker)
	buf.WriteByte('\n')
	buf.WriteString("nameserver ")
	buf.WriteString(listen.Unmap().String())
	buf.WriteByte('\n')
	if searchLine != "" {
		buf.WriteString(searchLine)
		buf.WriteByte('\n')
	}
	var opts []string
	if hasNdots {
		opts = append(opts, "ndots:"+strconv.Itoa(ndots))
	}
	if hasTimeout {
		opts = append(opts, "timeout:"+strconv.Itoa(timeout))
	}
	if hasAttempts {
		opts = append(opts, "attempts:"+strconv.Itoa(attempts))
	}
	if hasEDNS0 {
		opts = append(opts, "edns0")
	}
	if len(opts) > 0 {
		buf.WriteString("options ")
		buf.WriteString(strings.Join(opts, " "))
		buf.WriteByte('\n')
	}
	return []byte(buf.String())
}

func validSearchToken(s string) bool {
	if len(s) == 0 || len(s) > maxDomainLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_'
		if !ok {
			return false
		}
	}
	return true
}

func parseOptionUint(s string, minVal, maxVal int) (int, bool) {
	if len(s) == 0 || len(s) > 4 {
		return 0, false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < minVal || n > maxVal {
		return 0, false
	}
	return n, true
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func equalHash(a, b string) bool {
	return len(a) == 64 && len(b) == 64 && subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func isLowerHex(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')
}

func isHex64Lower(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < 64; i++ {
		if !isLowerHex(s[i]) {
			return false
		}
	}
	return true
}

func isCanonicalUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := 0; i < 36; i++ {
		c := s[i]
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		default:
			if !isLowerHex(c) {
				return false
			}
		}
	}
	return true
}

func encodeResolvedState(ifname, bootID string) ([]byte, error) {
	if !validInterfaceName(ifname) || !isCanonicalUUID(bootID) {
		return nil, errBackupState
	}
	data, err := json.Marshal(resolvedStateRecord{
		Method:    ModeResolved,
		Interface: ifname,
		BootID:    bootID,
	})
	if err != nil || len(data) == 0 || len(data) > maxStateBytes {
		return nil, errBackupState
	}
	return data, nil
}

func encodeFileState(rec stateRecord) ([]byte, error) {
	if len(rec.originalContent) > maxOriginalBytes {
		return nil, errBackupState
	}
	data, err := json.Marshal(fileStateRecord{
		Version:         stateVersion,
		Method:          ModeFile,
		Interface:       rec.ifname,
		Listen:          rec.listen,
		BootID:          rec.bootID,
		OriginalMode:    rec.originalMode,
		OriginalUID:     rec.originalUID,
		OriginalGID:     rec.originalGID,
		OriginalSHA256:  rec.originalSHA256,
		InstalledSHA256: rec.installedSHA256,
		OriginalContent: base64.StdEncoding.EncodeToString(rec.originalContent),
	})
	if err != nil || len(data) == 0 || len(data) > maxStateBytes {
		return nil, errBackupState
	}
	return data, nil
}

func decodeState(data []byte) (*stateRecord, error) {
	if len(data) == 0 || len(data) > maxStateBytes || !utf8.Valid(data) {
		return nil, errBackupState
	}
	d := json.NewDecoder(bytes.NewReader(data))
	tok, err := d.Token()
	if err != nil {
		return nil, errBackupState
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '{' {
		return nil, errBackupState
	}
	fields := make(map[string]json.RawMessage, 11)
	for d.More() {
		keyTok, err := d.Token()
		if err != nil {
			return nil, errBackupState
		}
		key, ok := keyTok.(string)
		if !ok {
			return nil, errBackupState
		}
		if _, dup := fields[key]; dup {
			return nil, errBackupState
		}
		var val json.RawMessage
		if err := d.Decode(&val); err != nil {
			return nil, errBackupState
		}
		fields[key] = val
	}
	end, err := d.Token()
	if err != nil || end != json.Delim('}') {
		return nil, errBackupState
	}
	var extra any
	if err := d.Decode(&extra); err != io.EOF {
		return nil, errBackupState
	}

	methodStr, err := decodeStrictString(fields["method"])
	if err != nil {
		return nil, errBackupState
	}
	switch Mode(methodStr) {
	case ModeResolved:
		if len(fields) != 3 {
			return nil, errBackupState
		}
		ifname, err := decodeStrictString(fields["interface"])
		if err != nil || !validInterfaceName(ifname) {
			return nil, errBackupState
		}
		bootID, err := decodeStrictString(fields["boot_id"])
		if err != nil || !isCanonicalUUID(bootID) {
			return nil, errBackupState
		}
		return &stateRecord{
			method: ModeResolved,
			ifname: ifname,
			bootID: bootID,
		}, nil
	case ModeFile:
		if len(fields) != 11 {
			return nil, errBackupState
		}
		ver, err := decodeStrictUint32(fields["version"])
		if err != nil || int(ver) != stateVersion {
			return nil, errBackupState
		}
		ifname, err := decodeStrictString(fields["interface"])
		if err != nil || !validInterfaceName(ifname) {
			return nil, errBackupState
		}
		listenStr, err := decodeStrictString(fields["listen"])
		if err != nil {
			return nil, errBackupState
		}
		listenAP, err := netip.ParseAddrPort(listenStr)
		if err != nil || !validLoopbackListen(listenAP) || listenAP.Port() != 53 {
			return nil, errBackupState
		}
		bootID, err := decodeStrictString(fields["boot_id"])
		if err != nil || !isCanonicalUUID(bootID) {
			return nil, errBackupState
		}
		origMode, err := decodeStrictUint32(fields["original_mode"])
		if err != nil || origMode > 0o7777 {
			return nil, errBackupState
		}
		origUID, err := decodeStrictUint32(fields["original_uid"])
		if err != nil {
			return nil, errBackupState
		}
		origGID, err := decodeStrictUint32(fields["original_gid"])
		if err != nil {
			return nil, errBackupState
		}
		origSHA, err := decodeStrictString(fields["original_sha256"])
		if err != nil || !isHex64Lower(origSHA) {
			return nil, errBackupState
		}
		instSHA, err := decodeStrictString(fields["installed_sha256"])
		if err != nil || !isHex64Lower(instSHA) {
			return nil, errBackupState
		}
		b64, err := decodeStrictString(fields["original_content"])
		if err != nil || strings.ContainsAny(b64, "\r\n") {
			return nil, errBackupState
		}
		content, err := base64.StdEncoding.Strict().DecodeString(b64)
		if err != nil || len(content) > maxOriginalBytes {
			return nil, errBackupState
		}
		if !equalHash(sha256Hex(content), origSHA) {
			return nil, errBackupState
		}
		return &stateRecord{
			version:         int(ver),
			method:          ModeFile,
			ifname:          ifname,
			listen:          listenStr,
			bootID:          bootID,
			originalMode:    origMode,
			originalUID:     origUID,
			originalGID:     origGID,
			originalSHA256:  origSHA,
			installedSHA256: instSHA,
			originalContent: content,
		}, nil
	default:
		return nil, errBackupState
	}
}

func decodeStrictString(raw json.RawMessage) (string, error) {
	if len(raw) == 0 || raw[0] != '"' {
		return "", errBackupState
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil || strings.ContainsRune(s, utf8.RuneError) {
		return "", errBackupState
	}
	return s, nil
}

func decodeStrictUint32(raw json.RawMessage) (uint32, error) {
	if len(raw) == 0 || raw[0] < '0' || raw[0] > '9' {
		return 0, errBackupState
	}
	var v uint32
	if err := json.Unmarshal(raw, &v); err != nil {
		return 0, errBackupState
	}
	return v, nil
}

func dnsAddrArg(ap netip.AddrPort) string {
	if ap.Port() == 53 {
		return ap.Addr().Unmap().String()
	}
	return ap.String()
}
