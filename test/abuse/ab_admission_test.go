package abuse

import (
	"net/netip"
	"testing"

	"github.com/zed378/zedhub/internal/agent/admission"
)

// TestAB03AdmissionRejectsWideAllowedIPs covers the admission boundary only;
// encrypted source-spoofing packet evidence still requires the Linux lab.
func TestAB03AdmissionRejectsWideAllowedIPs(t *testing.T) {
	for _, s := range []string{"0.0.0.0/0", "::/0", "100.64.0.0/24", "fd00::/64"} {
		if err := admission.ValidateAllowedIPs([]netip.Prefix{netip.MustParsePrefix(s)}); err == nil {
			t.Fatal("wide AllowedIPs accepted")
		}
	}
}
