package metrics

import (
	"bytes"
	"math"
	"testing"
)

// AB-05/AB-21: arbitrary observations must preserve counter monotonicity and
// rejected updates must not mutate an exported snapshot or grow label domains.
func FuzzCounterUpdates(f *testing.F) {
	f.Add(float64(0), float64(1), "none")
	f.Add(math.MaxFloat64, math.MaxFloat64, "none")
	f.Add(float64(-1), math.NaN(), "unlisted")
	f.Add(math.Inf(1), math.Inf(-1), "none")
	f.Fuzz(func(t *testing.T, first, second float64, reason string) {
		if len(reason) > 1024 {
			t.Skip()
		}
		r := registry(t, 1)
		register(t, r, Definition{
			Name: "zedhub_property_total", Kind: Counter,
			Labels: map[string][]string{"reason": {"none"}},
		})
		for _, delta := range []float64{first, second} {
			before := r.Text()
			previous := r.families["zedhub_property_total"].samples["none"].value
			err := r.Add("zedhub_property_total", Labels{"reason": reason}, delta)
			if err != nil {
				if !bytes.Equal(r.Text(), before) {
					t.Fatal("rejected observation changed exposition")
				}
				continue
			}
			current := r.families["zedhub_property_total"].samples["none"].value
			if reason != "none" || math.IsNaN(current) || math.IsInf(current, 0) || current < previous {
				t.Fatal("counter accepted invalid label or non-monotonic/non-finite value")
			}
			if err := r.Add("zedhub_property_total", Labels{"reason": reason}, 0); err != nil {
				t.Fatal(err)
			}
			stable := r.Text()
			if !bytes.Equal(stable, r.Text()) {
				t.Fatal("repeated snapshot changed exposition")
			}
			stable[0] = '!'
			if r.Text()[0] != '#' {
				t.Fatal("snapshot aliases registry storage")
			}
		}
	})
}
