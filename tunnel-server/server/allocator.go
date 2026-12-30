package server

import (
	"fmt"
	"net"
	"sync"
)

// PortAllocator manages listeners on the server public port pool.
type PortAllocator struct {
	mu        sync.Mutex
	start, end int
	listeners map[int]net.Listener
}

func NewPortAllocator(start, end int) *PortAllocator {
	if start < 1 || end > 65535 || start > end {
		start, end = 10000, 60000
	}
	return &PortAllocator{start: start, end: end, listeners: make(map[int]net.Listener)}
}

// Acquire binds a desired port or chooses the next free port in the pool.
// It returns the bound listener and the chosen port.
func (p *PortAllocator) Acquire(desired int) (net.Listener, int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if desired > 0 {
		if _, exists := p.listeners[desired]; exists {
			return nil, 0, fmt.Errorf("public port %d already allocated", desired)
		}
		ln, err := net.Listen("tcp", fmt.Sprintf("0.0.0.0:%d", desired))
		if err != nil {
			return nil, 0, err
		}
		p.listeners[desired] = ln
		return ln, desired, nil
	}
	for port := p.start; port <= p.end; port++ {
		if _, exists := p.listeners[port]; exists {
			continue
		}
		ln, err := net.Listen("tcp", fmt.Sprintf("0.0.0.0:%d", port))
		if err == nil {
			p.listeners[port] = ln
			return ln, port, nil
		}
	}
	return nil, 0, fmt.Errorf("public port pool %d-%d exhausted", p.start, p.end)
}

func (p *PortAllocator) Release(port int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if ln, ok := p.listeners[port]; ok {
		_ = ln.Close()
		delete(p.listeners, port)
	}
}

func (p *PortAllocator) ReleaseAll() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for port, ln := range p.listeners {
		_ = ln.Close()
		delete(p.listeners, port)
	}
}
