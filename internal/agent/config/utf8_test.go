package config

import (
	"errors"
	"testing"
)

func TestAB04_ConfigRejectsMalformedUTF8ControllerIdentity(t *testing.T) {
	// ADR-054 binds exact identity bytes; JSON replacement must not repair them.
	data := append([]byte(`{"controllerID":"controller-`), 0xff)
	data = append(data, []byte(`","caFile":"/ca"}`)...)
	if cfg, err := Parse(data); cfg != nil || !errors.Is(err, ErrInvalidConfig) {
		t.Fatal("accepted malformed UTF-8 controller identity")
	}
}
