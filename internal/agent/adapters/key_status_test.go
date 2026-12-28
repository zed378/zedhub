package adapters_test

import (
	"testing"
	"time"
)

func TestStatusReportsOwnKeyExpiry(t *testing.T) {
	for _, tc := range []struct {
		name string
		left time.Duration
		soon bool
	}{
		{"far", 30 * 24 * time.Hour, false},
		{"soon", 6 * 24 * time.Hour, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, views, _, _, _ := fixture(t)
			v := installed()
			v.KeyExpiresUnixS = time.Now().Add(tc.left).Unix()
			if err := views.Publish(v); err != nil {
				t.Fatal(err)
			}
			st, err := a.Status(t.Context())
			if err != nil || st.KeyExpires != v.KeyExpiresUnixS || st.KeyExpiringSoon != tc.soon {
				t.Fatalf("status = %+v, %v", st, err)
			}
		})
	}
	a, _, _, _, _ := fixture(t)
	if st, err := a.Status(t.Context()); err != nil || st.KeyExpires != 0 || st.KeyExpiringSoon {
		t.Fatalf("unknown expiry: %+v, %v", st, err)
	}
}
