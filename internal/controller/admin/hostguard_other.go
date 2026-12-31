//go:build !linux

package admin

import (
	"io"

	"github.com/zed378/zedhub/internal/controller/pepper"
)

type unsupportedHostGuard struct{}

func newDefaultHostGuard() HostGuard {
	return unsupportedHostGuard{}
}

func (unsupportedHostGuard) CheckAdminPrivilege() error {
	return ErrUnsupportedPlatform
}

func (unsupportedHostGuard) VerifyExistingDB(_ string) error {
	return ErrUnsupportedPlatform
}

func (unsupportedHostGuard) PrepareDaemonDB(_ string) error {
	return ErrUnsupportedPlatform
}

func (unsupportedHostGuard) EnsureDaemonSidecars(_ string) error {
	return ErrUnsupportedPlatform
}

func (unsupportedHostGuard) LoadPepper(_, _ string) (pepper.Secret, error) {
	return pepper.Secret{}, ErrUnsupportedPlatform
}

func (unsupportedHostGuard) PrepareBackupDir(_ string) error {
	return ErrUnsupportedPlatform
}

func (unsupportedHostGuard) PrepareRestoreTarget(_ string) error {
	return ErrUnsupportedPlatform
}

func (unsupportedHostGuard) OpenKeyFile(_ string, _ bool) (io.ReadCloser, error) {
	return nil, ErrUnsupportedPlatform
}
