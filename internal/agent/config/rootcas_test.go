package config

import (
	"crypto/x509"
	"testing"
)

type trustConfig interface {
	RootCAs() (*x509.CertPool, error)
}

func TestAB10_UnloadedConfigCannotSupplyTrust(t *testing.T) {
	parsed, err := Parse([]byte(`{"controllerURL":"https://controller.example","controllerID":"controller.example","caFile":"/ca.pem"}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, cfg := range []*Config{nil, {}, parsed} {
		trusted, ok := any(cfg).(trustConfig)
		if !ok {
			t.Fatal("configuration has no validated trust accessor")
		}
		pool, err := trusted.RootCAs()
		if pool != nil || err != ErrInvalidConfig {
			t.Fatal("unloaded configuration supplied implicit trust")
		}
	}
}
