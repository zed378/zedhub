//go:build !linux && !windows

package cli

func readSecretFile(string) ([]byte, error) { return nil, errSecretInput }
