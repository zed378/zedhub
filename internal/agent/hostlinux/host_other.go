//go:build !linux

package hostlinux

import (
	"github.com/zed378/zedhub/internal/agent/filter"
	"github.com/zed378/zedhub/internal/agent/wg"
)

func newDataplane(wg.ManagerConfig) (Dataplane, error) {
	return nil, ErrUnsupportedPlatform
}

func newFilter(filter.Config) (filter.Manager, error) {
	return nil, ErrUnsupportedPlatform
}
