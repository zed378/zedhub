package transport

import "time"

// maxSeenNodes bounds the memory for nodes that are gone (AB-05, initial value).
const maxSeenNodes = 4096

// NodeSeen reports whether nodeID has a control stream, and when its last one
// ended. The time is zero if none ended since the process started (ADR-221).
func (r *StreamRegistry) NodeSeen(nodeID string) (connected bool, ended time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	_, connected = r.byNode[nodeID]
	return connected, r.seen[nodeID]
}

// unbindLocked removes the stream of nodeID and remembers when that was.
func (r *StreamRegistry) unbindLocked(nodeID string) {
	delete(r.byNode, nodeID)
	if _, known := r.seen[nodeID]; !known && len(r.seen) >= maxSeenNodes {
		oldest, at := "", time.Time{}
		for id, t := range r.seen {
			if oldest == "" || t.Before(at) {
				oldest, at = id, t
			}
		}
		delete(r.seen, oldest)
	}
	r.seen[nodeID] = time.Now()
}
