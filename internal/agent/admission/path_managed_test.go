package admission

import (
	"errors"
	"net/netip"
	"testing"
)

func TestPathManagedCopiedWithoutChangingValidation(t *testing.T) {
	t.Run("managed-without-endpoint", func(t *testing.T) {
		v, local := candidate()
		v.Peers[0].PathManaged = true
		got, err := ValidateView(v, local)
		if err != nil {
			t.Fatalf("ValidateView: %v", err)
		}
		if !got.Peers[0].PathManaged || !got.View.Peers[0].PathManaged {
			t.Fatal("PathManaged was not copied to ValidatedView")
		}
		if got.Peers[0].Endpoint != nil {
			t.Fatalf("unexpected endpoint: %v", got.Peers[0].Endpoint)
		}
		if len(got.Filter.GrantOut4)+len(got.Filter.GrantOut6)+len(got.Filter.GrantIn4)+len(got.Filter.GrantIn6) != 0 {
			t.Fatal("PathManaged changed default-deny filter policy")
		}
		// Mutating caller input must not alias the validated plan.
		v.Peers[0].PathManaged = false
		if !got.Peers[0].PathManaged || !got.View.Peers[0].PathManaged {
			t.Fatal("validated view aliased caller PathManaged")
		}
	})

	t.Run("managed-with-valid-endpoint-and-grant", func(t *testing.T) {
		v, local := candidate()
		ep := netip.MustParseAddrPort("192.0.2.5:51820")
		v.Peers[0].PathManaged = true
		v.Peers[0].Endpoints = []netip.AddrPort{ep}
		v.Peers[0].MayInitiateEcho = true
		got, err := ValidateView(v, local)
		if err != nil {
			t.Fatalf("ValidateView: %v", err)
		}
		if !got.Peers[0].PathManaged {
			t.Fatal("PathManaged was not copied")
		}
		if got.Peers[0].Endpoint == nil || *got.Peers[0].Endpoint != ep {
			t.Fatalf("Endpoint = %v, want %v", got.Peers[0].Endpoint, ep)
		}
		if len(got.Filter.GrantOut4) != 1 || len(got.Filter.GrantOut6) != 1 || len(got.Filter.GrantIn4) != 0 {
			t.Fatal("PathManaged changed filter grants")
		}
		v.Peers[0].Endpoints[0] = netip.MustParseAddrPort("192.0.2.9:9999")
		if *got.Peers[0].Endpoint != ep {
			t.Fatal("validated endpoint aliased caller slice")
		}
	})

	t.Run("unmanaged-default-false", func(t *testing.T) {
		v, local := candidate()
		got, err := ValidateView(v, local)
		if err != nil {
			t.Fatalf("ValidateView: %v", err)
		}
		if got.Peers[0].PathManaged || got.View.Peers[0].PathManaged {
			t.Fatal("default peer unexpectedly marked PathManaged")
		}
	})

	t.Run("wide-allowed-ips-still-rejected", func(t *testing.T) {
		v, local := candidate()
		v.Peers[0].PathManaged = true
		v.Peers[0].AllowedIPs = []netip.Prefix{netip.MustParsePrefix("100.64.0.0/24")}
		if _, err := ValidateView(v, local); !errors.Is(err, ErrWideAllowedIPs) {
			t.Fatalf("err = %v, want ErrWideAllowedIPs", err)
		}
	})

	t.Run("invalid-endpoint-still-rejected", func(t *testing.T) {
		v, local := candidate()
		v.Peers[0].PathManaged = true
		v.Peers[0].Endpoints = []netip.AddrPort{netip.MustParseAddrPort("[fe80::1%eth0]:1234")}
		if _, err := ValidateView(v, local); !errors.Is(err, ErrInvalidEndpoint) {
			t.Fatalf("err = %v, want ErrInvalidEndpoint", err)
		}
	})
}
