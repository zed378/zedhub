package metrics

import (
	"bytes"
	"math"
	"strconv"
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
			t.Skip("reason exceeds the bounded fuzz input budget")
		}
		r := registry(t, 1)
		register(t, r, Definition{
			Name: "zedhub_property_total", Kind: Counter,
			Labels: map[string][]string{"reason": {"none"}},
		})
		var total float64
		for _, delta := range []float64{first, second} {
			before := r.Text()
			valid := reason == "none" && delta >= 0 && !math.IsNaN(delta) && !math.IsInf(delta, 0) && !math.IsInf(total+delta, 0)
			err := r.Add("zedhub_property_total", Labels{"reason": reason}, delta)
			if !valid {
				if err == nil {
					t.Fatal("invalid observation accepted")
				}
				if !bytes.Equal(r.Text(), before) {
					t.Fatal("rejected observation changed exposition")
				}
				continue
			}
			if err != nil {
				t.Fatalf("valid observation rejected: %v", err)
			}
			total += delta
			want := "# HELP zedhub_property_total \n# TYPE zedhub_property_total counter\nzedhub_property_total{reason=\"none\"} " + strconv.FormatFloat(total, 'g', -1, 64) + "\n"
			if string(r.Text()) != want {
				t.Fatal("accepted observation did not export the expected counter sum")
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
