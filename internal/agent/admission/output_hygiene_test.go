package admission

import (
	"net/netip"
	"strings"
	"testing"
)

// AB-21: rejection errors name the field/category without disclosing peer input.
func TestAB21_AdmissionErrorsWithholdRawInput(t *testing.T) {
	for _, field := range []string{"network", "self_address", "peer_address", "grant"} {
		t.Run(field, func(t *testing.T) {
			v, local := candidate()
			canary := "SYNTHETIC_U329_SECRET_DO_NOT_OUTPUT"
			raw := "198.51.100.231/24"
			switch field {
			case "network":
				v.NetworkID = canary
			case "self_address":
				v.Self.Addresses = []netip.Prefix{netip.MustParsePrefix(raw)}
			case "peer_address":
				v.Peers[0].AllowedIPs = []netip.Prefix{netip.MustParsePrefix(raw)}
			case "grant":
				v.InboundGrants = []InboundGrant{{GrantID: canary, SourceNodeID: v.Peers[0].NodeID, SourceIPs: []netip.Prefix{netip.MustParsePrefix(raw)}}}
			}
			_, err := ValidateView(v, local)
			if err == nil {
				t.Fatal("invalid view accepted")
			}
			for _, forbidden := range []string{canary, raw, v.Peers[0].NodeID} {
				if strings.Contains(err.Error(), forbidden) {
					t.Fatal("rejection exposed raw input; output withheld")
				}
			}
		})
	}
}
