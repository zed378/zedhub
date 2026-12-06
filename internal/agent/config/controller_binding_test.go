package config

import "testing"

func TestADR113ControllerAddressOptionalTrustRequired(t *testing.T) {
	if _, err := Parse([]byte(`{"controllerID":"controller-one","caFile":"/ca.pem"}`)); err != nil {
		t.Fatal("address omission rejected")
	}
	for _, raw := range []string{`{"caFile":"/ca.pem"}`, `{"controllerID":"controller-one"}`, `{"controllerID":"controller-one","caFile":"/ca.pem","controllerURL":null}`} {
		if _, err := Parse([]byte(raw)); err == nil {
			t.Fatal("invalid trust or null address accepted")
		}
	}
}
