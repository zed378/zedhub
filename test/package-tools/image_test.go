package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestImageHoldsProgramAndLicensesOnly(t *testing.T) {
	src := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(src, []byte("synthetic"), 0o600); err != nil {
		t.Fatal(err)
	}
	item := func(dst string) content {
		return content{Src: src, Dst: dst, Info: fileInfo{Mode: 0o644, Owner: "root", Group: "root"}}
	}
	folder := func(dst string) content {
		return content{Dst: dst, Type: "dir", Info: fileInfo{Mode: 0o755, Owner: "root", Group: "root"}}
	}
	doc := "/usr/share/doc/zedhub-relay"
	items := []content{
		folder("/etc"), folder("/etc/zedhub"), item("/etc/zedhub/controller.env"),
		folder("/usr"), folder("/usr/bin"), item("/usr/bin/zedhub-relay"),
		folder("/usr/lib"), item("/usr/lib/zedhub-relay.service"),
		folder("/usr/share"), folder("/usr/share/doc"), folder(doc), item(doc + "/LICENSE"), item(doc + "/README"),
	}
	kept, err := imageContents("zedhub-relay", items)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"/usr", "/usr/bin", "/usr/bin/zedhub-relay", "/usr/share", "/usr/share/doc", doc, doc + "/LICENSE"}
	if len(kept) != len(want) {
		t.Fatalf("kept %d entries, want %d", len(kept), len(want))
	}
	for i := range want {
		if kept[i].Dst != want[i] {
			t.Errorf("entry %d = %s, want %s", i, kept[i].Dst, want[i])
		}
	}
	if _, err := imageContents("zedhub-relay", items[:6]); err == nil {
		t.Error("an image without a license was accepted")
	}

	epoch := time.Unix(1700000000, 0).UTC()
	a, err := buildImage("zedhub-relay", "amd64", "0.0.0~dev.1", "1", epoch, items)
	if err != nil {
		t.Fatal(err)
	}
	b, err := buildImage("zedhub-relay", "amd64", "0.0.0~dev.1", "1", epoch, items)
	if err != nil || !bytes.Equal(a, b) {
		t.Fatalf("two builds differ: %v", err)
	}
	if !bytes.Contains(a, []byte(`"localhost/zedhub-relay:0.0.0-dev.1"`)) {
		t.Error("the image has no local name")
	}
}
