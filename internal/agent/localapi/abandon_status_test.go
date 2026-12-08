package localapi

import (
	"encoding/json"
	"testing"
)

// ADR-143: the optional flag must round-trip and disappear when inactive.
func TestStatusAbandoningFlag(t *testing.T) {
	var status StatusResult
	if err := json.Unmarshal([]byte(`{"state":"abandoning","abandoning":true}`), &status); err != nil {
		t.Fatal("decode status")
	}
	encoded, err := json.Marshal(status)
	if err != nil {
		t.Fatal("encode status")
	}
	var fields map[string]any
	if json.Unmarshal(encoded, &fields) != nil || fields["abandoning"] != true {
		t.Fatal("abandonment flag lost in response")
	}
	encoded, err = json.Marshal(StatusResult{State: "down"})
	if err != nil {
		t.Fatal("encode inactive status")
	}
	fields = nil
	if json.Unmarshal(encoded, &fields) != nil {
		t.Fatal("decode inactive status")
	}
	if _, present := fields["abandoning"]; present {
		t.Fatal("inactive optional flag emitted")
	}
}
