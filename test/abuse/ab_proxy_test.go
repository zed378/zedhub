package abuse

import (
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/agent/control"
)

func TestAB21_ProxyJSONErrorsRedactInput(t *testing.T) {
	const sentinel = "SYNTHETIC_PROXY_SECRET"
	for _, input := range []string{
		`{"url":"http://` + sentinel + `:password@proxy.example"}`,
		`{"url":"http://proxy.example","` + sentinel + `":true}`,
		`{"url":"http://proxy.example","credentialsFile":"` + sentinel + `","credentialsFile":"/other"}`,
	} {
		_, err := control.ParseProxyConfig([]byte(input), nil)
		if err == nil || strings.Contains(err.Error(), sentinel) {
			t.Fatal("proxy error missing or exposed input")
		}
	}
	_, err := control.ParseProxyCredentials([]byte(sentinel + "\ninvalid"))
	if err == nil || strings.Contains(err.Error(), sentinel) {
		t.Fatal("credential error missing or exposed input")
	}
}
