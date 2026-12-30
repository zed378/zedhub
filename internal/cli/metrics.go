package cli

import (
	"encoding/json"
	"unicode/utf8"

	"github.com/zed378/zedhub/internal/cli/localclient"
)

func (r Runner) renderMetrics(c command, b json.RawMessage) int {
	var wire struct {
		Text *string `json:"text"`
	}
	if localclient.Decode(b, &wire) != nil || wire.Text == nil || !validMetricsText(*wire.Text) {
		return r.failure(c.method, 1, "invalid daemon metrics response")
	}
	if !c.json {
		return r.output(*wire.Text)
	}
	// The generic JSON scrubber replaces LF; validated metrics must round-trip exactly.
	data, err := json.Marshal(struct {
		Text string `json:"text"`
	}{*wire.Text})
	if err != nil {
		return 1
	}
	return r.output(string(data) + "\n")
}

func validMetricsText(text string) bool {
	if len(text) > 64<<10 || !utf8.ValidString(text) {
		return false
	}
	for i := range len(text) {
		if b := text[i]; b != '\n' && (b < 0x20 || b > 0x7e) {
			return false
		}
	}
	return true
}
