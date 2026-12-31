package launchd

import (
	"bytes"
	"encoding/xml"
	"errors"
	"io"
	"strings"
	"testing"
)

func FuzzPlist(f *testing.F) {
	f.Add("/usr/local/bin/zedhubd", "/etc/zedhub/agent.json")
	f.Add("/usr/local/bin/zedhubd</string><key>Evil</key><string>", "/etc/zedhub/agent.json")
	f.Add("/a&b<c>d\"e'f", "/etc/zedhub/a&b.json")
	f.Add("relative/path", "/etc/zedhub/agent.json")
	f.Add("/bad\nline", "/etc/zedhub/agent.json")
	f.Add("/"+strings.Repeat("a", maxPathBytes), "/etc/zedhub/agent.json")
	f.Add("/\xff", "/etc/zedhub/agent.json")

	f.Fuzz(func(t *testing.T, program, config string) {
		out, err := Plist(program, config)
		if err != nil {
			if !errors.Is(err, ErrInvalidPath) {
				t.Fatalf("unexpected error: %v", err)
			}
			return
		}
		if len(program) > maxPathBytes || len(config) > maxPathBytes {
			t.Fatalf("Plist accepted oversized path: %d, %d", len(program), len(config))
		}
		if !strings.HasPrefix(program, "/") || !strings.HasPrefix(config, "/") {
			t.Fatalf("Plist accepted non-absolute path")
		}
		// Rendered XML must parse cleanly and never inject extra elements.
		dec := xml.NewDecoder(bytes.NewReader(out))
		var (
			stringsSeen []string
			inString    bool
			cur         strings.Builder
		)
		for {
			tok, decErr := dec.Token()
			if errors.Is(decErr, io.EOF) {
				break
			}
			if decErr != nil {
				t.Fatalf("Plist produced invalid XML: %v", decErr)
			}
			switch el := tok.(type) {
			case xml.StartElement:
				if el.Name.Local == "string" {
					inString = true
					cur.Reset()
				}
			case xml.CharData:
				if inString {
					cur.Write(el)
				}
			case xml.EndElement:
				if el.Name.Local == "string" {
					stringsSeen = append(stringsSeen, cur.String())
					inString = false
				}
			}
		}
		want := []string{Label, program, "--config", config, errorLogPath}
		if len(stringsSeen) != len(want) {
			t.Fatalf("XML string element count %d != %d (element injection?)", len(stringsSeen), len(want))
		}
		for i := range want {
			if stringsSeen[i] != want[i] {
				t.Fatalf("XML string[%d] mismatch", i)
			}
		}
	})
}
