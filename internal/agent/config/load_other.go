//go:build !linux && !windows && !darwin

package config

import "errors"

var ErrUnsupported = errors.New("root-owned agent configuration loading is unsupported on this operating system")

func loadFile(string) (*Config, error) { return nil, ErrUnsupported }
