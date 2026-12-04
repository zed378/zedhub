package keys

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"log/slog"
	"reflect"
	"testing"

	"github.com/zed378/zedhub/internal/agent/wg"
)

type handoffEnvelope struct{ Key wg.PrivateKey }

func TestWireGuardPrivateKeyHandoff(t *testing.T) {
	identity, err := Generate()
	if err != nil {
		t.Fatal("generate synthetic identity")
	}
	got, err := identity.WireGuardPrivateKey()
	if err != nil {
		t.Fatal("handoff rejected valid identity")
	}
	want, err := wg.NewPrivateKey(identity.privateMaterial().nodePrivate)
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatal("handoff did not retain the node private key")
	}
	// P1-10: the backend must receive a copy, not mutable identity storage.
	identity.privateMaterial().nodePrivate[0] ^= 0xff
	if !reflect.DeepEqual(got, want) {
		t.Fatal("handoff shares mutable identity storage")
	}
}

func TestAB21_WireGuardPrivateKeyRejectsMissingMaterial(t *testing.T) {
	var nilMaterial *identityMaterial
	zero := &identityMaterial{}
	for _, identity := range []*Identity{nil, {}, {material: &nilMaterial}, {material: &zero}} {
		key, err := identity.WireGuardPrivateKey()
		if err == nil || !reflect.DeepEqual(key, wg.PrivateKey{}) {
			t.Fatal("invalid identity produced a usable backend key")
		}
		if err.Error() != "keys: WireGuard node key unavailable" {
			t.Fatal("handoff error was not sanitized")
		}
	}
}

func TestAB21_WireGuardPrivateKeyHandoffRedacted(t *testing.T) {
	identity, err := Generate()
	if err != nil {
		t.Fatal("generate synthetic identity")
	}
	key, err := identity.WireGuardPrivateKey()
	if err != nil {
		t.Fatal("handoff failed")
	}
	for _, value := range []any{key, &key, handoffEnvelope{key}, struct{ key wg.PrivateKey }{key}} {
		for _, format := range []string{"%v", "%+v", "%#v", "%x", "%X", "%s", "%q", "%d", "%f"} {
			assertNoPrivateBytes(t, identity, fmt.Sprintf(format, value))
		}
	}
	for _, value := range []any{key, &key, handoffEnvelope{key}} {
		for _, marshal := range []func(any) ([]byte, error){json.Marshal, xml.Marshal} {
			data, err := marshal(value)
			if err != nil || !bytes.Contains(data, []byte("[REDACTED]")) {
				t.Fatal("handoff serialization was not redacted")
			}
			assertNoPrivateBytes(t, identity, string(data))
		}
	}
	var logs bytes.Buffer
	slog.New(slog.NewJSONHandler(&logs, nil)).Info("synthetic handoff", "key", key, "spec", wg.DeviceSpec{PrivateKey: key})
	assertNoPrivateBytes(t, identity, logs.String())
	if !bytes.Contains(logs.Bytes(), []byte("[REDACTED]")) {
		t.Fatal("handoff structured logging was not redacted")
	}
}
