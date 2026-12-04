package abuse

import (
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/agent/config"
)

func TestAB21_AgentConfigErrorsDoNotExposeInput(t *testing.T) {
	secret := "SYNTHETIC_SECRET_AGENT_CONFIG"
	input := []byte(`{"controllerURL":"https://controller.example","controllerID":"controller.example","caFile":"/etc/zedhub/ca.pem","unknown":"` + secret + `"}`)
	_, err := config.Parse(input)
	if err == nil {
		t.Fatal("Parse accepted unknown field")
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatalf("config error exposed synthetic secret: %v", err)
	}
}

func TestAB04_AB21_AgentConfigADR097RejectsUnsafeInput(t *testing.T) {
	base := `{"controllerURL":"https://controller.example","controllerID":"controller.example","caFile":"/ca"`
	for _, suffix := range []string{
		`,"listenPort":65536}`, `,"listenPort":null}`,
		`,"listenPort":51820,"listenPort":1}`,
		`,"controllerID":"SYNTHETIC_SECRET_AGENT_CONFIG"}`,
		`,"nodeID":"SYNTHETIC_SECRET_AGENT_CONFIG"}`,
		`,"networkID":"SYNTHETIC_SECRET_AGENT_CONFIG"}`,
		`,"stateDir":"/` + strings.Repeat("x", 4096) + `"}`,
	} {
		cfg, err := config.Parse([]byte(base + suffix))
		if err == nil || cfg != nil {
			t.Fatal("unsafe configuration was accepted")
		}
		if err != config.ErrInvalidConfig {
			t.Fatal("configuration error must not contain input")
		}
	}
}
