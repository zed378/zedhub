//go:build !linux

package admin

func setRestrictiveUmask() func() { return func() {} }
