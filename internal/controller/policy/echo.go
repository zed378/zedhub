package policy

import (
	"bytes"
	"encoding/json"
	"slices"

	"github.com/zed378/zedhub/internal/controller/store"
)

// Edge is a directed echo grant from before policies existed (ADR-062).
type Edge struct{ From, To store.ID }

// FromEchoGrants writes the document that permits exactly the given edges. Each
// edge gets its own rule, because a rule with two sources and two destinations
// would also permit pairs that nobody granted.
func FromEchoGrants(edges []Edge) ([]byte, error) {
	if len(edges) > MaxRules {
		return nil, ErrTooLarge
	}
	type rule struct {
		Sources          []string `json:"sources"`
		Destinations     []string `json:"destinations"`
		Protocol         Protocol `json:"protocol"`
		DestinationPorts []int    `json:"destinationPorts"`
	}
	doc := struct {
		Version int        `json:"version"`
		Groups  []struct{} `json:"groups"`
		Allow   []rule     `json:"allow"`
		Tests   []struct{} `json:"tests"`
	}{Version, []struct{}{}, make([]rule, 0, len(edges)), []struct{}{}}
	edges = slices.Clone(edges)
	slices.SortFunc(edges, func(a, b Edge) int {
		if c := bytes.Compare(a.From[:], b.From[:]); c != 0 {
			return c
		}
		return bytes.Compare(a.To[:], b.To[:])
	})
	for i, e := range edges {
		if e.From == e.To || e.From.IsZero() || e.To.IsZero() || (i > 0 && e == edges[i-1]) {
			return nil, ErrFacts
		}
		doc.Allow = append(doc.Allow, rule{
			Sources: []string{"node:" + e.From.String()}, Destinations: []string{"node:" + e.To.String()},
			Protocol: Echo, DestinationPorts: []int{},
		})
	}
	out, err := json.Marshal(doc)
	if err != nil {
		return nil, err
	}
	if len(out) > MaxBytes {
		return nil, ErrTooLarge
	}
	return out, nil
}
