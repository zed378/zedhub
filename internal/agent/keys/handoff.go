package keys

import (
	"errors"

	"github.com/zed378/zedhub/internal/agent/wg"
)

// WireGuardPrivateKey copies the node key into the backend's redacted holder.
// P1-10 and AB-21 restrict this handoff to the privileged, node-local data
// plane; callers must never send it over the control or local API transports.
// LoadOrCreate verifies persisted custody; this method exposes no raw bytes.
func (i *Identity) WireGuardPrivateKey() (wg.PrivateKey, error) {
	material := i.privateMaterial()
	if material != nil {
		key, err := wg.NewPrivateKey(material.nodePrivate)
		if err == nil {
			return key, nil
		}
	}
	return wg.PrivateKey{}, errors.New("keys: WireGuard node key unavailable")
}
