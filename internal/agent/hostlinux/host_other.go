//go:build !linux && !windows && !darwin

package hostlinux

import (
	"github.com/zed378/zedhub/internal/agent/filter"
	"github.com/zed378/zedhub/internal/agent/wg"
)

func newDataplane(wg.ManagerConfig) (Dataplane, error) {
	return nil, ErrUnsupportedPlatform
}

func newFilter(filter.Config, Dataplane) (filter.Manager, error) {
	return nil, ErrUnsupportedPlatform
}
