package state

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/netip"

	"github.com/zed378/zedhub/internal/controlproto"
	"github.com/zed378/zedhub/internal/strictjson"
)

const (
	exitFile         = "exit.state"
	maxExitBytes     = 1 << 10
	exitVersion      = 1
	MaxExitResolvers = 3 // initial value, as in resolv.conf
)

// ErrExitCorrupt reports a choice that cannot be read. The caller must block the
// traffic: the user did select an exit (ADR-216).
var ErrExitCorrupt = errors.New("state storage: exit choice is corrupt")

// ExitChoice is the exit that a user of this host selected. It has no secret and
// no controller ever sees it.
type ExitChoice struct {
	NodeID   string
	AllowLAN bool
	// Resolvers answer the queries of this host through the exit. Empty if the
	// agent does not manage DNS on this host.
	Resolvers []netip.Addr
	// Revoked is set when the exit lost its approval or its policy rule. The user
	// has to select an exit again.
	Revoked bool
}

type exitWire struct {
	Version   int          `json:"version"`
	NodeID    string       `json:"node"`
	AllowLAN  bool         `json:"allowLAN"`
	Resolvers []netip.Addr `json:"resolvers"`
	Revoked   bool         `json:"revoked"`
}

func (c ExitChoice) valid() bool {
	if controlproto.ValidateCanonicalUUID(c.NodeID) != nil || len(c.Resolvers) > MaxExitResolvers {
		return false
	}
	for _, a := range c.Resolvers {
		if !a.IsValid() || a.Is4In6() || a.Zone() != "" || a.IsUnspecified() {
			return false
		}
	}
	return true
}

func encodeExit(c ExitChoice) ([]byte, error) {
	if !c.valid() {
		return nil, errors.New("state storage: invalid exit choice")
	}
	return json.Marshal(exitWire{Version: exitVersion, NodeID: c.NodeID, AllowLAN: c.AllowLAN, Resolvers: c.Resolvers, Revoked: c.Revoked})
}

func decodeExit(data []byte) (*ExitChoice, error) {
	if len(data) > maxExitBytes || strictjson.Check(data) != nil {
		return nil, ErrExitCorrupt
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	var w exitWire
	if d.Decode(&w) != nil || w.Version != exitVersion {
		return nil, ErrExitCorrupt
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, ErrExitCorrupt
	}
	c := &ExitChoice{NodeID: w.NodeID, AllowLAN: w.AllowLAN, Resolvers: w.Resolvers, Revoked: w.Revoked}
	if !c.valid() {
		return nil, ErrExitCorrupt
	}
	return c, nil
}
