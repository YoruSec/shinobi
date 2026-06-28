package shinobi

import (
	"context"
	"math/rand"
	"net"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

// Resolver performs A/AAAA lookups against a fixed set of nameservers,
// round-robining across them, independent of the host's /etc/resolv.conf.
type Resolver struct {
	r       *net.Resolver
	timeout time.Duration
}

// NewResolver builds a Resolver that dials the given servers (port 53 assumed
// when none is specified) round-robin.
func NewResolver(servers []string, timeout time.Duration) *Resolver {
	var idx uint32
	dialer := &net.Dialer{Timeout: timeout}
	r := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			n := atomic.AddUint32(&idx, 1)
			server := servers[int(n)%len(servers)]
			if _, _, err := net.SplitHostPort(server); err != nil {
				server = net.JoinHostPort(server, "53")
			}
			return dialer.DialContext(ctx, network, server)
		},
	}
	return &Resolver{r: r, timeout: timeout}
}

// Resolve returns the sorted IPs for host and whether it resolved at all.
func (rr *Resolver) Resolve(ctx context.Context, host string) ([]string, bool) {
	ctx, cancel := context.WithTimeout(ctx, rr.timeout)
	defer cancel()
	addrs, err := rr.r.LookupHost(ctx, host)
	if err != nil || len(addrs) == 0 {
		return nil, false
	}
	sort.Strings(addrs)
	return addrs, true
}

const wildcardCharset = "abcdefghijklmnopqrstuvwxyz0123456789"

// IsWildcard reports whether the domain answers for a random label, which
// indicates wildcard DNS (and therefore likely false positives on resolution).
func (rr *Resolver) IsWildcard(ctx context.Context, domain string) bool {
	b := make([]byte, 20)
	for i := range b {
		b[i] = wildcardCharset[rand.Intn(len(wildcardCharset))]
	}
	_, ok := rr.Resolve(ctx, string(b)+"."+domain)
	return ok
}

// ResolveAll concurrently resolves hosts and returns a map of host -> IPs for
// those that resolve, bounded by concurrency.
func ResolveAll(ctx context.Context, hosts []string, rr *Resolver, concurrency int) map[string][]string {
	live := make(map[string][]string)
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, concurrency)

	for _, h := range hosts {
		wg.Add(1)
		sem <- struct{}{}
		go func(host string) {
			defer wg.Done()
			defer func() { <-sem }()
			if ips, ok := rr.Resolve(ctx, host); ok {
				mu.Lock()
				live[host] = ips
				mu.Unlock()
			}
		}(h)
	}
	wg.Wait()
	return live
}
