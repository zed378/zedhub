//go:build !linux

package cli

func readSecretFile(string) ([]byte, error) { return nil, errSecretInput }
