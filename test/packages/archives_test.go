package packages

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"path"
	"strconv"
	"strings"
)

const (
	maxArchive = 512 << 20
	maxMember  = 128 << 20
	maxEntries = 8192
)

type member struct {
	name           string
	mode, uid, gid uint32
	mtime          int64
	user, group    string
	dir, config    bool
	data           []byte
}

type archive struct {
	files   map[string]member
	control map[string]member
	meta    map[string]string
	scripts map[string]string
	stamps  []int64
}

func bounded(r io.Reader, limit int64) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, errors.New("archive size limit")
	}
	return b, nil
}

func cleanName(s string) (string, error) {
	s = strings.TrimPrefix(s, "./")
	s = strings.TrimSuffix(s, "/")
	if s == "." || s == "" {
		return "", nil
	}
	if strings.Contains(s, "\\") || strings.HasPrefix(s, "/") || path.Clean(s) != s || s == ".." || strings.HasPrefix(s, "../") {
		return "", errors.New("unsafe archive path")
	}
	return s, nil
}

func insert(files map[string]member, m member) error {
	name, err := cleanName(m.name)
	if err != nil || len(files) >= maxEntries {
		return errors.New("invalid archive entry")
	}
	if name == "" {
		if !m.dir || m.mode != 0o755 || m.uid != 0 || m.gid != 0 || len(m.data) != 0 || (m.user != "" && m.user != "root") || (m.group != "" && m.group != "root") {
			return errors.New("unsafe archive root entry")
		}
		return nil
	}
	if _, ok := files[name]; ok {
		return fmt.Errorf("duplicate entry %s", name)
	}
	m.name = name
	files[name] = m
	return nil
}

func readTar(r io.Reader) (map[string]member, error) {
	lr := &io.LimitedReader{R: r, N: maxArchive + 1}
	tr := tar.NewReader(lr)
	files := make(map[string]member)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		if h.Size < 0 || h.Size > maxMember || (h.Typeflag != tar.TypeReg && h.Typeflag != tar.TypeDir) || h.Uid < 0 || h.Gid < 0 || h.Mode < 0 || h.Mode > 0o177777 || (h.Typeflag == tar.TypeDir && h.Size != 0) {
			return nil, errors.New("unsupported tar member")
		}
		for key := range h.PAXRecords {
			if key != "path" && key != "mtime" {
				return nil, fmt.Errorf("unexpected tar extension %s", key)
			}
		}
		body, err := bounded(tr, maxMember)
		if err != nil {
			return nil, err
		}
		m := member{name: h.Name, mode: uint32(h.Mode), uid: uint32(h.Uid), gid: uint32(h.Gid), mtime: h.ModTime.Unix(), user: h.Uname, group: h.Gname, dir: h.Typeflag == tar.TypeDir, data: body}
		if err := insert(files, m); err != nil {
			return nil, err
		}
	}
	tail, err := bounded(lr, maxArchive)
	if err != nil {
		return nil, err
	}
	if lr.N <= 0 || len(bytes.Trim(tail, "\x00")) != 0 {
		return nil, errors.New("tar expansion limit")
	}
	return files, nil
}

func tarGzip(data []byte) (map[string]member, error) {
	gz, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	defer func() { _ = gz.Close() }()
	return readTar(gz)
}

func readDeb(data []byte) (archive, error) {
	result := archive{}
	if len(data) > maxArchive || !bytes.HasPrefix(data, []byte("!<arch>\n")) {
		return result, errors.New("invalid ar magic or size")
	}
	parts := make(map[string][]byte)
	for pos := 8; pos < len(data); {
		if pos+60 > len(data) {
			return result, io.ErrUnexpectedEOF
		}
		h := data[pos : pos+60]
		if string(h[58:60]) != "`\n" || strings.TrimSpace(string(h[28:34])) != "0" || strings.TrimSpace(string(h[34:40])) != "0" {
			return result, errors.New("invalid ar header or owner")
		}
		stamp, err := strconv.ParseInt(strings.TrimSpace(string(h[16:28])), 10, 64)
		if err != nil || stamp < 0 {
			return result, errors.New("invalid ar timestamp")
		}
		result.stamps = append(result.stamps, stamp)
		n, err := strconv.ParseUint(strings.TrimSpace(string(h[48:58])), 10, 32)
		if err != nil || n > maxArchive || uint64(pos+60)+n > uint64(len(data)) {
			return result, errors.New("invalid ar length")
		}
		name := strings.TrimSuffix(strings.TrimSpace(string(h[:16])), "/")
		if _, exists := parts[name]; exists || len(parts) >= 3 {
			return result, errors.New("unexpected ar member")
		}
		parts[name] = data[pos+60 : pos+60+int(n)]
		pos += 60 + int(n) + int(n%2)
	}
	if len(parts) != 3 || string(parts["debian-binary"]) != "2.0\n" {
		return result, errors.New("invalid deb members")
	}
	var err error
	if result.files, err = tarGzip(parts["data.tar.gz"]); err != nil {
		return result, err
	}
	if result.control, err = tarGzip(parts["control.tar.gz"]); err != nil {
		return result, err
	}
	result.meta = make(map[string]string)
	for _, line := range strings.Split(string(result.control["control"].data), "\n") {
		if k, v, ok := strings.Cut(line, ": "); ok {
			result.meta[k] = v
		}
	}
	result.scripts = make(map[string]string)
	for _, pair := range [][2]string{{"postinst", "postinstall"}, {"prerm", "preremove"}, {"postrm", "postremove"}} {
		result.scripts[pair[1]] = string(result.control[pair[0]].data)
	}
	for _, name := range strings.Fields(string(result.control["conffiles"].data)) {
		name = strings.TrimPrefix(name, "/")
		m, ok := result.files[name]
		if !ok || m.config {
			return result, errors.New("invalid conffiles")
		}
		m.config = true
		result.files[name] = m
	}
	return result, nil
}

type rpmTag struct {
	typ, count uint32
	data       []byte
}

func rpmHeader(data []byte, pos int) (map[uint32]rpmTag, int, error) {
	if pos < 0 || pos+16 > len(data) || !bytes.Equal(data[pos:pos+4], []byte{0x8e, 0xad, 0xe8, 1}) {
		return nil, 0, errors.New("invalid rpm header")
	}
	n := uint64(binary.BigEndian.Uint32(data[pos+8 : pos+12]))
	size := uint64(binary.BigEndian.Uint32(data[pos+12 : pos+16]))
	start := uint64(pos) + 16 + n*16
	end := start + size
	if n > maxEntries || size > 8<<20 || end > uint64(len(data)) {
		return nil, 0, errors.New("rpm header size limit")
	}
	tags := make(map[uint32]rpmTag)
	for i := uint64(0); i < n; i++ {
		p := uint64(pos) + 16 + i*16
		tag := binary.BigEndian.Uint32(data[p : p+4])
		typ := binary.BigEndian.Uint32(data[p+4 : p+8])
		offset := uint64(binary.BigEndian.Uint32(data[p+8 : p+12]))
		count := binary.BigEndian.Uint32(data[p+12 : p+16])
		if offset > size || count > maxArchive {
			return nil, 0, errors.New("invalid rpm tag bounds")
		}
		if _, ok := tags[tag]; ok {
			return nil, 0, errors.New("duplicate rpm tag")
		}
		tags[tag] = rpmTag{typ: typ, count: count, data: data[start+offset : end]}
	}
	return tags, int(end), nil
}

func rpmStrings(tag rpmTag) ([]string, error) {
	if (tag.typ != 6 && tag.typ != 8 && tag.typ != 9) || tag.count > maxEntries {
		return nil, errors.New("invalid rpm string tag")
	}
	var out []string
	data := tag.data
	for i := uint32(0); i < tag.count; i++ {
		n := bytes.IndexByte(data, 0)
		if n < 0 || n > 65536 {
			return nil, errors.New("invalid rpm string")
		}
		out = append(out, string(data[:n]))
		data = data[n+1:]
	}
	return out, nil
}

func rpmNumbers(tag rpmTag) ([]uint32, error) {
	width := uint32(4)
	if tag.typ == 3 {
		width = 2
	} else if tag.typ != 4 {
		return nil, errors.New("invalid rpm integer type")
	}
	if tag.count > maxEntries || uint64(tag.count)*uint64(width) > uint64(len(tag.data)) {
		return nil, errors.New("invalid rpm integer bounds")
	}
	out := make([]uint32, tag.count)
	for i := range out {
		if width == 2 {
			out[i] = uint32(binary.BigEndian.Uint16(tag.data[i*2 : i*2+2]))
		} else {
			out[i] = binary.BigEndian.Uint32(tag.data[i*4 : i*4+4])
		}
	}
	return out, nil
}

func rpmScripts(tags map[uint32]rpmTag) (map[string]string, error) {
	// ADR-222: reject unknown header tags so new scriptlet forms cannot pass silently.
	metadata := map[uint32]bool{
		63: true, 100: true,
		1000: true, 1001: true, 1002: true, 1003: true, 1004: true, 1005: true,
		1006: true, 1007: true, 1009: true, 1010: true, 1011: true, 1014: true,
		1015: true, 1016: true, 1020: true, 1021: true, 1022: true,
		1028: true, 1030: true, 1033: true, 1034: true, 1035: true, 1036: true,
		1037: true, 1039: true, 1040: true, 1044: true, 1045: true, 1046: true,
		1047: true, 1048: true, 1049: true, 1050: true, 1053: true, 1054: true,
		1055: true, 1064: true, 1090: true, 1091: true, 1095: true, 1096: true,
		1097: true, 1112: true, 1113: true, 1116: true, 1117: true, 1118: true,
		1124: true, 1125: true, 1126: true, 1140: true, 1141: true, 1142: true,
		1143: true, 1144: true, 1145: true, 5011: true, 5062: true, 5092: true,
		5093: true, 5097: true,
	}
	scripts := map[uint32]string{1024: "postinstall", 1025: "preremove", 1026: "postremove"}
	programs := map[uint32]bool{1086: true, 1087: true, 1088: true}
	for id := range tags {
		if !metadata[id] && scripts[id] == "" && !programs[id] {
			return nil, fmt.Errorf("unapproved rpm tag %d (including scriptlets and triggers)", id)
		}
	}
	for id := range programs {
		values, err := rpmStrings(tags[id])
		if err != nil || len(values) != 1 || values[0] != "/bin/sh" {
			return nil, fmt.Errorf("unapproved rpm script interpreter tag %d", id)
		}
	}
	result := make(map[string]string)
	for id, name := range scripts {
		values, err := rpmStrings(tags[id])
		if err != nil || len(values) != 1 {
			return nil, fmt.Errorf("invalid rpm script %s", name)
		}
		result[name] = values[0]
	}
	return result, nil
}

func readRPM(data []byte) (archive, error) {
	result := archive{meta: make(map[string]string), scripts: make(map[string]string)}
	if len(data) < 96 || len(data) > maxArchive || !bytes.Equal(data[:4], []byte{0xed, 0xab, 0xee, 0xdb}) {
		return result, errors.New("invalid rpm lead")
	}
	_, pos, err := rpmHeader(data, 96)
	if err != nil {
		return result, err
	}
	tags, pos, err := rpmHeader(data, (pos+7)&^7)
	if err != nil {
		return result, err
	}
	if result.scripts, err = rpmScripts(tags); err != nil {
		return result, err
	}
	buildTime, err := rpmNumbers(tags[1006])
	if err != nil || len(buildTime) != 1 {
		return result, errors.New("invalid rpm build time")
	}
	result.stamps = append(result.stamps, int64(buildTime[0]))
	for id, name := range map[uint32]string{1000: "name", 1001: "version", 1002: "release", 1004: "summary", 1005: "description", 1014: "license", 1021: "os", 1022: "arch", 1124: "payload", 1125: "compression"} {
		v, err := rpmStrings(tags[id])
		if err != nil || len(v) != 1 {
			return result, fmt.Errorf("invalid rpm metadata %s", name)
		}
		result.meta[name] = v[0]
	}
	requires, nameErr := rpmStrings(tags[1049])
	versions, versionErr := rpmStrings(tags[1050])
	flags, flagErr := rpmNumbers(tags[1048])
	if err := errors.Join(nameErr, versionErr, flagErr); err != nil {
		return result, err
	}
	if len(versions) != len(requires) || len(flags) != len(requires) {
		return result, errors.New("invalid rpm dependencies")
	}
	var packages []string
	for i, name := range requires {
		if name == "/bin/sh" || strings.HasPrefix(name, "rpmlib(") {
			continue
		}
		if versions[i] != "" {
			operator := map[uint32]string{2: "<", 4: ">", 8: "=", 10: "<=", 12: ">="}[uint32(flags[i])&14]
			name += " " + operator + " " + versions[i]
		}
		packages = append(packages, name)
	}
	result.meta["depends"] = strings.Join(packages, ", ")
	if result.meta["payload"] != "cpio" || result.meta["compression"] != "gzip" {
		return result, errors.New("rpm payload must be gzip cpio")
	}
	gz, err := gzip.NewReader(bytes.NewReader(data[pos:]))
	if err != nil {
		return result, err
	}
	body, err := bounded(gz, maxArchive)
	closeErr := gz.Close()
	if err != nil {
		return result, err
	}
	if closeErr != nil {
		return result, closeErr
	}
	if result.files, err = readCPIO(body); err != nil {
		return result, err
	}
	names, e1 := rpmStrings(tags[1117])
	dirs, e2 := rpmStrings(tags[1118])
	indexes, e3 := rpmNumbers(tags[1116])
	modes, e4 := rpmNumbers(tags[1030])
	flags, e5 := rpmNumbers(tags[1037])
	users, e6 := rpmStrings(tags[1039])
	groups, e7 := rpmStrings(tags[1040])
	mtimes, e8 := rpmNumbers(tags[1034])
	if errors.Join(e1, e2, e3, e4, e5, e6, e7, e8) != nil || len(names) != len(result.files) || len(indexes) != len(names) || len(modes) != len(names) || len(flags) != len(names) || len(users) != len(names) || len(groups) != len(names) || len(mtimes) != len(names) {
		return result, errors.New("invalid rpm file table")
	}
	seen := make(map[string]bool)
	for i, name := range names {
		if indexes[i] >= uint32(len(dirs)) {
			return result, errors.New("invalid rpm directory index")
		}
		full := strings.TrimPrefix(dirs[indexes[i]]+name, "/")
		m, ok := result.files[full]
		if !ok || seen[full] || modes[i]&0o7777 != m.mode || (modes[i]&0o170000 == 0o040000) != m.dir || int64(mtimes[i]) != m.mtime {
			return result, fmt.Errorf("rpm header/payload mismatch %s", full)
		}
		seen[full] = true
		if flags[i] != 0 && flags[i] != 17 {
			return result, errors.New("unexpected rpm file flags")
		}
		m.config = flags[i] == 17
		m.user, m.group = users[i], groups[i]
		result.files[full] = m
	}
	return result, nil
}

func readCPIO(data []byte) (map[string]member, error) {
	files := make(map[string]member)
	for pos := 0; ; {
		if pos+110 > len(data) || string(data[pos:pos+6]) != "070701" {
			return nil, errors.New("invalid newc header")
		}
		var fields [13]uint32
		for i := range fields {
			v, err := strconv.ParseUint(string(data[pos+6+i*8:pos+14+i*8]), 16, 32)
			if err != nil {
				return nil, err
			}
			fields[i] = uint32(v)
		}
		mode, uid, gid, size, namesize := fields[1], fields[2], fields[3], uint64(fields[6]), uint64(fields[11])
		start := uint64(pos + 110)
		if namesize == 0 || namesize > 4096 || start+namesize > uint64(len(data)) || data[start+namesize-1] != 0 {
			return nil, errors.New("invalid cpio name size")
		}
		name := string(data[start : start+namesize-1])
		start = (start + namesize + 3) &^ 3
		if size > maxMember || start+size > uint64(len(data)) {
			return nil, errors.New("invalid cpio member size")
		}
		if name == "TRAILER!!!" {
			if size != 0 || len(bytes.Trim(data[start:], "\x00")) != 0 {
				return nil, errors.New("invalid cpio trailer")
			}
			return files, nil
		}
		kind := mode & 0o170000
		if kind != 0o100000 && kind != 0o040000 {
			return nil, errors.New("unsupported cpio file type")
		}
		if err := insert(files, member{name: name, mode: mode & 0o7777, uid: uid, gid: gid, mtime: int64(fields[5]), dir: kind == 0o040000, data: data[start : start+size]}); err != nil {
			return nil, err
		}
		pos = int((start + size + 3) &^ 3)
	}
}
