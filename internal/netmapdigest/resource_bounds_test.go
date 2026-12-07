package netmapdigest

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/controlproto"
)

func TestAB04_DigestStringBounds(t *testing.T) {
	for _, field := range []string{"allowed_ips", "endpoints", "source_ips"} {
		for _, size := range []int{64, 65} {
			t.Run(fmt.Sprintf("%s/%d", field, size), func(t *testing.T) {
				env := buildGoldenSnapshot()
				value := strings.Repeat("x", size)
				switch field {
				case "allowed_ips":
					env.GetSnapshot().Peers[0].AllowedIps = []string{value}
				case "endpoints":
					env.GetSnapshot().Peers[0].Endpoints = []string{value}
				case "source_ips":
					env.GetSnapshot().InboundGrants[0].SourceIps = []string{value}
				}
				// ADR-090 / AB-04: isolate encoding bounds; semantic address
				// validation remains the controlproto caller's responsibility.
				for name, digest := range map[string]func() ([32]byte, error){
					"envelope":      func() ([32]byte, error) { return EnvelopeDigest(env) },
					"authorization": func() ([32]byte, error) { return AuthorizationDigest(env.GetSnapshot()) },
				} {
					t.Run(name, func(t *testing.T) {
						got, err := digest()
						if size == controlproto.MaxCIDRStringBytes {
							if err != nil {
								t.Fatalf("at-limit field rejected: %v", err)
							}
						} else if !errors.Is(err, ErrInvalidInput) || got != [32]byte{} {
							t.Fatalf("over-limit field returned digest %x, error %v", got, err)
						}
					})
				}
			})
		}
	}
}
