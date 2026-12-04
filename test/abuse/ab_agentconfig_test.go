package abuse

import (
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/agent/config"
)

func TestAB21_AgentConfigErrorsDoNotExposeInput(t *testing.T) {
	secret := "SYNTHETIC_SECRET_AGENT_CONFIG"
	input := []byte(`{"controllerURL":"https://controller.example","caFile":"/etc/zedhub/ca.pem","unknown":"` + secret + `"}`)
	_, err := config.Parse(input)
	if err == nil {
		t.Fatal("Parse accepted unknown field")
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatalf("config error exposed synthetic secret: %v", err)
	}
}
