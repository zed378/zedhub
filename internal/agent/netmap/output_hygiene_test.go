package netmap

import (
	"fmt"
	"strings"
	"testing"
)

// AB-21: hostile protocol fields cannot become diagnostics or status content.
func TestAB21_ReceiverWithholdsRawPeerInput(t *testing.T) {
	for _, field := range []string{"network", "endpoint", "address", "node", "recipient"} {
		t.Run(field, func(t *testing.T) {
			r, _, _ := peerViewReceiver(t)
			env := peerViewSnapshot()
			canary := "SYNTHETIC_U329_PRIVATE_KEY_TOKEN_COOKIE.lab.invalid"
			s := env.GetSnapshot()
			switch field {
			case "network":
				env.NetworkId = canary
			case "endpoint":
				s.Peers[0].Endpoints = []string{canary}
			case "address":
				s.Peers[0].AllowedIps = []string{canary}
			case "node":
				s.Peers[0].NodeId = canary
			case "recipient":
				env.RecipientNodeId = canary
			}
			err := r.HandleNetmap(t.Context(), env)
			if err == nil {
				t.Fatal("invalid input accepted")
			}
			if strings.Contains(err.Error(), canary) || strings.Contains(fmt.Sprint(r.Status()), canary) {
				t.Fatal("receiver diagnostic exposed canary; output withheld")
			}
		})
	}
}
