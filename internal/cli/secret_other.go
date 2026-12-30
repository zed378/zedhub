//go:build !linux && !windows && !darwin

package cli

func readSecretFile(string) ([]byte, error) { return nil, errSecretInput }
