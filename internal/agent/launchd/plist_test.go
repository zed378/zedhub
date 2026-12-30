package launchd

import (
	"bytes"
	"encoding/xml"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"
)

func TestPlistGolden(t *testing.T) {
	got, err := Plist("/usr/local/bin/zedhubd", "/Library/Application Support/Zedhub/agent.json")
	if err != nil {
		t.Fatalf("Plist: %v", err)
	}
	want := `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>com.zedhub.zedhubd</string>
	<key>ProgramArguments</key>
	<array>
		<string>/usr/local/bin/zedhubd</string>
		<string>--config</string>
		<string>/Library/Application Support/Zedhub/agent.json</string>
	</array>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<dict>
		<key>SuccessfulExit</key>
		<false/>
	</dict>
	<key>ThrottleInterval</key>
	<integer>10</integer>
	<key>ExitTimeOut</key>
	<integer>25</integer>
	<key>StandardErrorPath</key>
	<string>/var/log/zedhubd.log</string>
	<key>Umask</key>
	<integer>63</integer>
</dict>
</plist>
`
	if string(got) != want {
		t.Fatalf("Plist mismatch:\ngot:\n%s\nwant:\n%s", got, want)
	}
	assertValidPlist(t, got, "/usr/local/bin/zedhubd", "/Library/Application Support/Zedhub/agent.json")
}

func TestPlistEscaping(t *testing.T) {
	program := `/opt/a&b<c>d"e'f/zedhubd`
	config := `/etc/x'y"z>w<v&u/agent.json`
	got, err := Plist(program, config)
	if err != nil {
		t.Fatalf("Plist: %v", err)
	}
	text := string(got)
	wantProgram := `/opt/a&amp;b&lt;c&gt;d&#34;e&#39;f/zedhubd`
	wantConfig := `/etc/x&#39;y&#34;z&gt;w&lt;v&amp;u/agent.json`
	if !strings.Contains(text, "<string>"+wantProgram+"</string>") {
		t.Fatalf("program not escaped as expected:\n%s", text)
	}
	if !strings.Contains(text, "<string>"+wantConfig+"</string>") {
		t.Fatalf("config not escaped as expected:\n%s", text)
	}
	assertValidPlist(t, got, program, config)
}

func TestPlistRefusals(t *testing.T) {
	maxOK := "/" + strings.Repeat("a", maxPathBytes-1)
	got, err := Plist(maxOK, maxOK)
	if err != nil {
		t.Fatalf("max-length path refused: %v", err)
	}
	assertValidPlist(t, got, maxOK, maxOK)

	bad := []struct {
		name string
		path string
	}{
		{"empty", ""},
		{"relative", "zedhubd"},
		{"dot_relative", "./zedhubd"},
		{"subdir_relative", "usr/bin/zedhubd"},
		{"windows_path", `C:\Program Files\Zedhub\zedhubd.exe`},
		{"nul", "/bin/zed\x00hubd"},
		{"tab", "/bin/zed\thubd"},
		{"lf", "/bin/zed\nhubd"},
		{"cr", "/bin/zed\rhubd"},
		{"esc", "/bin/zed\x1bhubd"},
		{"us", "/bin/zed\x1fhubd"},
		{"del", "/bin/zed\x7fhubd"},
		{"c1_nel", "/bin/zed\u0085hubd"},
		{"c1_apc", "/bin/zed\u009fhubd"},
		{"invalid_utf8_byte", "/bin/\xffzedhubd"},
		{"invalid_utf8_overlong", "/bin/\xc0\xafzedhubd"},
		{"invalid_utf8_surrogate", "/bin/\xed\xa0\x80zedhubd"},
		{"too_long", "/" + strings.Repeat("a", maxPathBytes)},
	}
	for _, tc := range bad {
		t.Run("program_"+tc.name, func(t *testing.T) {
			if _, err := Plist(tc.path, "/etc/agent.json"); !errors.Is(err, ErrInvalidPath) {
				t.Fatalf("got %v, want ErrInvalidPath", err)
			}
		})
		t.Run("config_"+tc.name, func(t *testing.T) {
			if _, err := Plist("/usr/local/bin/zedhubd", tc.path); !errors.Is(err, ErrInvalidPath) {
				t.Fatalf("got %v, want ErrInvalidPath", err)
			}
		})
	}
}

func TestAB21_PlistErrorHidesPath(t *testing.T) {
	const canary = "CANARY_SECRET_PATH"
	_, err := Plist(canary, "/etc/agent.json")
	if !errors.Is(err, ErrInvalidPath) || strings.Contains(err.Error(), canary) {
		t.Fatalf("error = %v, want fixed ErrInvalidPath", err)
	}
}

func assertValidPlist(t *testing.T, data []byte, wantProgram, wantConfig string) {
	t.Helper()
	d := xml.NewDecoder(bytes.NewReader(data))
	dict, err := parsePlistValue(d)
	if err != nil {
		t.Fatalf("parse plist: %v", err)
	}
	top, ok := dict.(map[string]any)
	if !ok {
		t.Fatalf("root plist value = %T, want dict", dict)
	}
	if len(top) != 8 {
		t.Fatalf("dict keys = %d, want 8: %#v", len(top), top)
	}
	if top["Label"] != Label {
		t.Fatalf("Label = %v, want %s", top["Label"], Label)
	}
	args, ok := top["ProgramArguments"].([]string)
	if !ok || !slices.Equal(args, []string{wantProgram, "--config", wantConfig}) {
		t.Fatalf("ProgramArguments = %#v", top["ProgramArguments"])
	}
	if top["RunAtLoad"] != true {
		t.Fatalf("RunAtLoad = %v, want true", top["RunAtLoad"])
	}
	keepAlive, ok := top["KeepAlive"].(map[string]any)
	if !ok || len(keepAlive) != 1 || keepAlive["SuccessfulExit"] != false {
		t.Fatalf("KeepAlive = %#v, want {SuccessfulExit:false}", top["KeepAlive"])
	}
	if top["ThrottleInterval"] != "10" {
		t.Fatalf("ThrottleInterval = %v, want 10", top["ThrottleInterval"])
	}
	if top["ExitTimeOut"] != "25" {
		t.Fatalf("ExitTimeOut = %v, want 25", top["ExitTimeOut"])
	}
	if top["StandardErrorPath"] != errorLogPath {
		t.Fatalf("StandardErrorPath = %v, want %s", top["StandardErrorPath"], errorLogPath)
	}
	if top["Umask"] != "63" {
		t.Fatalf("Umask = %v, want 63", top["Umask"])
	}
}

func parsePlistValue(d *xml.Decoder) (any, error) {
	for {
		tok, err := d.Token()
		if err != nil {
			return nil, err
		}
		se, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		switch se.Name.Local {
		case "plist":
			v, err := parsePlistValue(d)
			if err != nil {
				return nil, err
			}
			// Drain past </plist> to EOF so trailing malformed XML fails the test.
			sawEnd := false
			for {
				tok, err := d.Token()
				if errors.Is(err, io.EOF) {
					if !sawEnd {
						return nil, errors.New("missing closing plist tag")
					}
					return v, nil
				}
				if err != nil {
					return nil, err
				}
				if end, ok := tok.(xml.EndElement); ok && end.Name.Local == "plist" && !sawEnd {
					sawEnd = true
				}
			}
		case "dict":
			return parsePlistDict(d)
		case "array":
			return parsePlistArray(d)
		case "string", "integer", "key":
			return readText(d, se.Name.Local)
		case "true":
			if err := skipEnd(d, "true"); err != nil {
				return nil, err
			}
			return true, nil
		case "false":
			if err := skipEnd(d, "false"); err != nil {
				return nil, err
			}
			return false, nil
		default:
			return nil, errors.New("unexpected element: " + se.Name.Local)
		}
	}
}

func parsePlistDict(d *xml.Decoder) (map[string]any, error) {
	out := make(map[string]any)
	for {
		tok, err := d.Token()
		if err != nil {
			return nil, err
		}
		switch t := tok.(type) {
		case xml.EndElement:
			if t.Name.Local != "dict" {
				return nil, errors.New("unexpected end element: " + t.Name.Local)
			}
			return out, nil
		case xml.StartElement:
			if t.Name.Local != "key" {
				return nil, errors.New("expected key, got: " + t.Name.Local)
			}
			k, err := readText(d, "key")
			if err != nil {
				return nil, err
			}
			v, err := parsePlistValue(d)
			if err != nil {
				return nil, err
			}
			out[k] = v
		}
	}
}

func parsePlistArray(d *xml.Decoder) ([]string, error) {
	var out []string
	for {
		tok, err := d.Token()
		if err != nil {
			return nil, err
		}
		switch t := tok.(type) {
		case xml.EndElement:
			if t.Name.Local != "array" {
				return nil, errors.New("unexpected end element: " + t.Name.Local)
			}
			return out, nil
		case xml.StartElement:
			if t.Name.Local != "string" {
				return nil, errors.New("expected string, got: " + t.Name.Local)
			}
			s, err := readText(d, "string")
			if err != nil {
				return nil, err
			}
			out = append(out, s)
		}
	}
}

func readText(d *xml.Decoder, elem string) (string, error) {
	var buf strings.Builder
	for {
		tok, err := d.Token()
		if err != nil {
			return "", err
		}
		switch t := tok.(type) {
		case xml.CharData:
			buf.Write(t)
		case xml.EndElement:
			if t.Name.Local != elem {
				return "", errors.New("mismatched end element: " + t.Name.Local)
			}
			return buf.String(), nil
		default:
			return "", errors.New("unexpected token in " + elem)
		}
	}
}

func skipEnd(d *xml.Decoder, elem string) error {
	for {
		tok, err := d.Token()
		if err != nil {
			return err
		}
		if end, ok := tok.(xml.EndElement); ok {
			if end.Name.Local != elem {
				return errors.New("mismatched end element: " + end.Name.Local)
			}
			return nil
		}
	}
}
