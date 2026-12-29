//go:build !linux && !windows

package config

import "errors"

var ErrUnsupported = errors.New("root-owned agent configuration loading is unsupported on this operating system")

func loadFile(string) (*Config, error) { return nil, ErrUnsupported }
