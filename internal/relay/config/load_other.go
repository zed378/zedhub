//go:build !linux

package config

func loadFile(string) (*Config, error) {
	return nil, ErrUnsupported
}
