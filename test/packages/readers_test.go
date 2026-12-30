package packages

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"testing"
)

func TestAB20_ArchiveRootCannotWidenPermissions(t *testing.T) {
	for _, tc := range []struct {
		name       string
		mode       int64
		uid, gid   int
		wantReject bool
	}{
		{"root", 0o755, 0, 0, false},
		{"writable", 0o777, 0, 0, true},
		{"setuid", 0o4755, 0, 0, true},
		{"nonroot", 0o755, 1000, 0, true},
		{"othergroup", 0o755, 0, 1000, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			gz := gzip.NewWriter(&buf)
			tw := tar.NewWriter(gz)
			if err := tw.WriteHeader(&tar.Header{Name: "./", Typeflag: tar.TypeDir, Mode: tc.mode, Uid: tc.uid, Gid: tc.gid, Uname: "root", Gname: "root"}); err != nil {
				t.Fatal(err)
			}
			if err := tw.Close(); err != nil {
				t.Fatal(err)
			}
			if err := gz.Close(); err != nil {
				t.Fatal(err)
			}
			if _, err := tarGzip(buf.Bytes()); (err != nil) != tc.wantReject {
				t.Fatalf("archive root rejected=%t, want %t: %v", err != nil, tc.wantReject, err)
			}
		})
	}
}

func TestAB20_RPMRejectsAdditionalScriptlets(t *testing.T) {
	text := func(s string) rpmTag {
		return rpmTag{typ: 6, count: 1, data: append([]byte(s), 0)}
	}
	for _, extra := range []uint32{0, 1023, 1065, 1070, 1079, 1080, 1085, 1151, 1152, 5066, 5076, 99999} {
		tags := map[uint32]rpmTag{
			1024: text("postinstall"), 1025: text("preremove"), 1026: text("postremove"),
			1086: text("/bin/sh"), 1087: text("/bin/sh"), 1088: text("/bin/sh"),
		}
		if extra != 0 {
			tags[extra] = text("unexpected executable code")
		}
		if _, err := rpmScripts(tags); (err != nil) != (extra != 0) {
			t.Errorf("extra tag %d: %v", extra, err)
		}
		if extra == 0 {
			tags[1086] = text("/bin/bash")
			if _, err := rpmScripts(tags); err == nil {
				t.Error("unexpected script interpreter accepted")
			}
		}
	}
}
