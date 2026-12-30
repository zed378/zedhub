//go:build !linux && !windows && !darwin

package netmon

import "context"

func defaultReadState(overlay string) (netState, error) {
	addrs, err := readHostAddrs(overlay)
	if err != nil {
		return netState{}, err
	}
	return netState{addrs: addrs}, nil
}

func defaultOverlayIndex(string) (uint32, bool) {
	return 0, false
}

func defaultWatch(context.Context, chan<- netlinkEvent) {
	// Non-Linux platforms rely on the periodic 5 s check; OnDegraded is not called.
}
