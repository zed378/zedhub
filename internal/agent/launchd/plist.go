// Package launchd renders the macOS LaunchDaemon property list for zedhubd (ADR-223).
package launchd

import (
	"bytes"
	"encoding/xml"
	"errors"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	// Label is the LaunchDaemon job label (P4-07 section 11).
	Label = "com.zedhub.zedhubd"

	errorLogPath = "/var/log/zedhubd.log"
	maxPathBytes = 1024

	// ThrottleInterval (10 s) and ExitTimeOut (25 s, covering two 10 s ADR-145
	// budgets) are initial values. Umask is decimal 63 because launchd.plist
	// integers are base 10, not octal 077.
	plistHead = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n" +
		"<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n" +
		"<plist version=\"1.0\">\n" +
		"<dict>\n" +
		"\t<key>Label</key>\n" +
		"\t<string>" + Label + "</string>\n" +
		"\t<key>ProgramArguments</key>\n" +
		"\t<array>\n" +
		"\t\t<string>"
	plistMid = "</string>\n" +
		"\t\t<string>--config</string>\n" +
		"\t\t<string>"
	plistTail = "</string>\n" +
		"\t</array>\n" +
		"\t<key>RunAtLoad</key>\n" +
		"\t<true/>\n" +
		"\t<key>KeepAlive</key>\n" +
		"\t<dict>\n" +
		"\t\t<key>SuccessfulExit</key>\n" +
		"\t\t<false/>\n" +
		"\t</dict>\n" +
		"\t<key>ThrottleInterval</key>\n" +
		"\t<integer>10</integer>\n" +
		"\t<key>ExitTimeOut</key>\n" +
		"\t<integer>25</integer>\n" +
		"\t<key>StandardErrorPath</key>\n" +
		"\t<string>" + errorLogPath + "</string>\n" +
		"\t<key>Umask</key>\n" +
		"\t<integer>63</integer>\n" +
		"</dict>\n" +
		"</plist>\n"
)

// ErrInvalidPath reports a rejected program or config path without echoing it (AB-21).
var ErrInvalidPath = errors.New("launchd: invalid path")

// Plist renders the LaunchDaemon property list for program and config.
func Plist(program, config string) ([]byte, error) {
	if !validPath(program) || !validPath(config) {
		return nil, ErrInvalidPath
	}
	var buf bytes.Buffer
	buf.Grow(len(plistHead) + len(plistMid) + len(plistTail) + len(program) + len(config))
	buf.WriteString(plistHead)
	if err := xml.EscapeText(&buf, []byte(program)); err != nil {
		return nil, ErrInvalidPath
	}
	buf.WriteString(plistMid)
	if err := xml.EscapeText(&buf, []byte(config)); err != nil {
		return nil, ErrInvalidPath
	}
	buf.WriteString(plistTail)
	return buf.Bytes(), nil
}

// validPath requires a POSIX absolute path because launchd runs on macOS even
// when tests execute on Windows.
func validPath(p string) bool {
	if !strings.HasPrefix(p, "/") || len(p) > maxPathBytes || !utf8.ValidString(p) {
		return false
	}
	for _, r := range p {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}
