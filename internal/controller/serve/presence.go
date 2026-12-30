package serve

import (
	"time"

	"github.com/zed378/zedhub/internal/controller/httpapi"
	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controller/transport"
)

// presence joins what the control streams and the relay feed know (ADR-221).
type presence struct {
	streams *transport.StreamRegistry
	relays  *telemetry
}

func (p presence) Node(id store.ID) (bool, time.Time) { return p.streams.NodeSeen(id.String()) }

func (p presence) RelayFetched(id store.ID) time.Time { return p.relays.relayFetchedAt(id) }

var _ httpapi.Presence = presence{}
