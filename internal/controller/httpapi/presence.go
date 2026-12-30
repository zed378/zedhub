package httpapi

import (
	"time"

	"github.com/zed378/zedhub/internal/controller/store"
)

// Presence tells what this process knows about connections (ADR-221). A zero
// time means unknown: nothing is stored, so a restart forgets everything.
type Presence interface {
	Node(id store.ID) (connected bool, ended time.Time)
	RelayFetched(id store.ID) time.Time
}

type noPresence struct{}

func (noPresence) Node(store.ID) (bool, time.Time) { return false, time.Time{} }
func (noPresence) RelayFetched(store.ID) time.Time { return time.Time{} }

func seenAt(t time.Time) *string {
	if t.IsZero() {
		return nil
	}
	s := timestamp(t.Unix())
	return &s
}
