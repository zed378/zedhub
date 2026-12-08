package wg

import (
	"net"
	"sync"
	"time"
)

// ADR-141: initial value; refuse excess clients before allocating a worker.
const maxUAPIConnections = 8

// serveUAPI shares the manager's connection registry and worker ownership so
// shutdown can interrupt and join every exchange (P1-09). Keeping this loop
// independent of the Linux device permits host-independent admission tests.
func serveUAPI(ln net.Listener, handle func(net.Conn), timeout time.Duration, mu *sync.Mutex, conns map[net.Conn]struct{}, workers *sync.WaitGroup) {
	defer workers.Done()
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		mu.Lock()
		if len(conns) >= maxUAPIConnections {
			mu.Unlock()
			_ = c.Close()
			continue
		}
		conns[c] = struct{}{}
		mu.Unlock()
		workers.Add(1)
		go func(uc net.Conn) {
			defer workers.Done()
			defer func() {
				_ = uc.Close()
				mu.Lock()
				delete(conns, uc)
				mu.Unlock()
			}()
			// P1-09: wgctrl userspace Close cannot interrupt a client read;
			// bound every accepted exchange, including during shutdown.
			if err := uc.SetDeadline(time.Now().Add(timeout)); err != nil {
				return
			}
			handle(uc)
		}(c)
	}
}
