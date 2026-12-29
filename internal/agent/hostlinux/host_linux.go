//go:build linux

package hostlinux

import (
	"github.com/zed378/zedhub/internal/agent/filter"
	"github.com/zed378/zedhub/internal/agent/wg"
)

var _ Dataplane = (*wg.Manager)(nil)

func newDataplane(cfg wg.ManagerConfig) (Dataplane, error) {
	m, err := wg.NewManager(cfg)
	if err != nil {
		return nil, err
	}
	return m, nil
}

func newFilter(cfg filter.Config, _ Dataplane) (filter.Manager, error) {
	m, err := filter.NewManager(cfg)
	if err != nil {
		return nil, err
	}
	return m, nil
}
