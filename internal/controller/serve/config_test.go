package serve

import "testing"

func TestAB10_ServeConfiguration(t *testing.T) {
	base := []string{"--db=db", "--listen=127.0.0.1:8443", "--controller-id=controller.example", "--pepper-file=pepper", "--tls-cert=cert", "--tls-key=key"}
	tests := []struct {
		name  string
		args  []string
		valid bool
	}{
		{"direct", base, true},
		{"originMissingRestrictions", append(append([]string{}, base...), "--origin-mtls", "--origin-client-ca=ca"), false},
		{"origin", append(append([]string{}, base...), "--origin-mtls", "--origin-client-ca=ca", "--mandatory-tunnel", "--allowed-tunnel-cidr=127.0.0.1/32"), true},
		{"missingIdentity", []string{"--tls-cert=cert", "--tls-key=key", "--pepper-file=pepper"}, false},
		{"identityNormalization", append(append([]string{}, base...), "--controller-id= controller.example "), false},
		{"tunnelWithoutMTLS", append(append([]string{}, base...), "--mandatory-tunnel"), false},
		{"unexpectedArgument", append(append([]string{}, base...), "unexpected"), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := ValidateArgs(tt.args); (err == nil) != tt.valid {
				t.Fatalf("valid=%t err=%v", tt.valid, err)
			}
		})
	}
}

func FuzzServeConfiguration(f *testing.F) {
	f.Add("controller.example")
	f.Add("\x00")
	f.Fuzz(func(t *testing.T, identity string) {
		_ = ValidateArgs([]string{"--controller-id=" + identity, "--pepper-file=pepper", "--tls-cert=cert", "--tls-key=key"})
	})
}
