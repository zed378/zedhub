package bootstrap

import (
	"context"
	"errors"
	"testing"

	"github.com/zed378/zedhub/internal/agent/config"
	"github.com/zed378/zedhub/internal/agent/discovery"
	"github.com/zed378/zedhub/internal/agent/wg"
)

type fakeMuxSource struct{}

func (fakeMuxSource) MuxBind() *wg.MuxBind { return nil }

func TestPortMappingCanBeTurnedOff(t *testing.T) {
	finder := discovery.New(discovery.Config{})
	for _, tc := range []struct {
		on        bool
		dataplane any
		want      bool
	}{{true, fakeMuxSource{}, true}, {false, fakeMuxSource{}, false}, {true, nil, false}} {
		p := newPortMapping(&config.Config{PortMapping: tc.on}, tc.dataplane, finder, nil, nil)
		if (p.service != nil) != tc.want {
			t.Fatalf("on=%v dataplane=%v: service present = %v", tc.on, tc.dataplane != nil, p.service != nil)
		}
		// Without a socket no router is asked, so this needs no network.
		viewNotifiers{finder, p}.NotifyBindChanged()
		p.networkChanged()
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if err := p.Run(ctx); !errors.Is(err, context.Canceled) {
			t.Fatalf("Run = %v", err)
		}
	}
}
