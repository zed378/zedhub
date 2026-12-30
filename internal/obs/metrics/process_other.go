//go:build !linux

package metrics

func registerProcessFiles(*Registry) (func(), error) { return func() {}, nil }
