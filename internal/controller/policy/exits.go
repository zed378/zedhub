package policy

import "github.com/zed378/zedhub/internal/controller/store"

// Exit is an approved exit node in one address family (ADR-216).
type Exit struct {
	Node   store.ID
	Family Family
}

// usableExits leaves out the exits of nodes that take no part now.
func usableExits(facts Facts, index map[store.ID]int) (set, error) {
	var out set
	for _, e := range facts.Exits {
		if e.Family != IPv4 && e.Family != IPv6 {
			return set{}, ErrFacts
		}
		if i, ok := index[e.Node]; ok {
			out[e.Family] |= 1 << i
		}
	}
	return out, nil
}
