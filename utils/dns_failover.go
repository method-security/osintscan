package utils

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/palantir/witchcraft-go-logging/wlog/svclog/svc1log"
)

const DNSResolverFailureThreshold = 3
const DNSAttemptTimeout = 5 * time.Second

func dnsHealthAddress(address string) string {
	address = strings.TrimSpace(address)
	for _, prefix := range []string{"udp:", "tcp:"} {
		if strings.HasPrefix(address, prefix) {
			return prefix + NormalizeDNSAddress(strings.TrimPrefix(address, prefix))
		}
	}
	if address == "" {
		return ""
	}
	return NormalizeDNSAddress(address)
}

type resolverHealthKey struct{}
type resolverFailure struct {
	consecutive int
}

// Health is scoped to one scan, including wildcard checks and recursive depths.
// Three consecutive failures remove a resolver for the rest of this scan.
type resolverHealth struct {
	mu     sync.Mutex
	failed map[string]resolverFailure
}

func WithDNSResolverHealth(ctx context.Context) context.Context {
	if _, ok := ctx.Value(resolverHealthKey{}).(*resolverHealth); ok {
		return ctx
	}
	return context.WithValue(ctx, resolverHealthKey{}, &resolverHealth{failed: make(map[string]resolverFailure)})
}

func DNSResolverAvailable(ctx context.Context, address string) bool {
	h, ok := ctx.Value(resolverHealthKey{}).(*resolverHealth)
	if !ok {
		return true
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	address = dnsHealthAddress(address)
	return h.failed[address].consecutive < DNSResolverFailureThreshold
}

func DNSResolverFailed(ctx context.Context, address string, err error) {
	if ctx.Err() != nil {
		return
	}
	h, ok := ctx.Value(resolverHealthKey{}).(*resolverHealth)
	if !ok {
		return
	}
	address = dnsHealthAddress(address)
	h.mu.Lock()
	state := h.failed[address]
	if state.consecutive >= DNSResolverFailureThreshold {
		h.mu.Unlock()
		return
	}
	state.consecutive++
	h.failed[address] = state
	h.mu.Unlock()
	if state.consecutive == DNSResolverFailureThreshold {
		svc1log.FromContext(ctx).Warn("Removing DNS resolver for the rest of this scan after repeated failures",
			svc1log.SafeParam("resolver", address), svc1log.SafeParam("error", err.Error()))
	}
}

func DNSResolverSucceeded(ctx context.Context, address string) {
	h, ok := ctx.Value(resolverHealthKey{}).(*resolverHealth)
	if !ok {
		return
	}
	h.mu.Lock()
	address = dnsHealthAddress(address)
	// An already-running successful lookup must not re-enable a removed resolver.
	if h.failed[address].consecutive < DNSResolverFailureThreshold {
		delete(h.failed, address)
	}
	h.mu.Unlock()
}

// DNSIsNotFound distinguishes valid negative DNS responses from resolver failures.
func DNSIsNotFound(err error) bool {
	var dnsErr *net.DNSError
	return errors.As(err, &dnsErr) && dnsErr.IsNotFound
}

// DNSFailover retries one operation across available servers. Health is shared
// through the command context; a removed server is never retried in that command.
// An empty address denotes the OS resolver, whose server selection stays with Go.
func DNSFailover[T any](ctx context.Context, addresses []string, start int, timeout time.Duration, lookup func(context.Context, string) (T, error)) (T, error) {
	ctx = WithDNSResolverHealth(ctx)
	var zero T
	var lastErr error
	if len(addresses) == 0 {
		addresses = []string{""}
	}
	if timeout <= 0 {
		timeout = DNSAttemptTimeout
	}
	for offset := range addresses {
		if err := ctx.Err(); err != nil {
			return zero, err
		}
		address := addresses[(start+offset)%len(addresses)]
		if address != "" && !DNSResolverAvailable(ctx, address) {
			continue
		}
		release := func() {}
		if address != "" {
			var err error
			release, err = AcquireDNSLookupCapacity(ctx, address)
			if err != nil {
				return zero, err
			}
			if !DNSResolverAvailable(ctx, address) {
				release()
				continue
			}
		}
		attempt, cancel := context.WithTimeout(ctx, timeout)
		value, err := lookup(attempt, address)
		cancel()
		release()
		if ctx.Err() != nil {
			return zero, ctx.Err()
		}
		if err == nil || DNSIsNotFound(err) {
			if address != "" {
				DNSResolverSucceeded(ctx, address)
			}
			return value, err
		}
		lastErr = err
		if address != "" {
			DNSResolverFailed(ctx, address, err)
		}
	}
	if lastErr != nil {
		return zero, fmt.Errorf("no usable DNS resolver: %w", lastErr)
	}
	return zero, fmt.Errorf("no usable DNS resolver")
}

// DNSResolver is implemented by Go's net.Resolver and the failover wrapper.
type DNSResolver interface {
	LookupHost(context.Context, string) ([]string, error)
	LookupAddr(context.Context, string) ([]string, error)
	LookupCNAME(context.Context, string) (string, error)
	LookupNS(context.Context, string) ([]*net.NS, error)
	LookupMX(context.Context, string) ([]*net.MX, error)
	LookupTXT(context.Context, string) ([]string, error)
	LookupSRV(context.Context, string, string, string) (string, []*net.SRV, error)
}

// FailoverResolver keeps Go lookup semantics while sharing server health across a command.
type FailoverResolver struct {
	addresses []string
	resolvers map[string]*net.Resolver
	health    *resolverHealth
	next      atomic.Uint64
	timeout   time.Duration
}

// NewFailoverResolver uses five-second attempts, or a shorter supplied per-attempt limit.
func NewFailoverResolver(ctx context.Context, addresses []string, timeout ...time.Duration) *FailoverResolver {
	ctx = WithDNSResolverHealth(ctx)
	if len(addresses) == 0 {
		addresses = []string{""}
	}
	normalized := make([]string, 0, len(addresses))
	seen := make(map[string]bool)
	for _, address := range addresses {
		address = strings.TrimSpace(address)
		if address != "" {
			address = NormalizeDNSAddress(address)
		}
		if !seen[address] {
			normalized = append(normalized, address)
			seen[address] = true
		}
	}
	addresses = normalized
	attemptTimeout := DNSAttemptTimeout
	if len(timeout) > 0 && timeout[0] > 0 && timeout[0] < attemptTimeout {
		attemptTimeout = timeout[0]
	}
	r := &FailoverResolver{addresses: append([]string(nil), addresses...), resolvers: make(map[string]*net.Resolver), health: ctx.Value(resolverHealthKey{}).(*resolverHealth), timeout: attemptTimeout}
	for _, address := range addresses {
		r.resolvers[address] = GetResolver(address, svc1log.FromContext(ctx))
	}
	return r
}

func resolverLookup[T any](ctx context.Context, r *FailoverResolver, lookup func(context.Context, *net.Resolver) (T, error)) (T, error) {
	ctx = context.WithValue(ctx, resolverHealthKey{}, r.health)
	start := int((r.next.Add(1) - 1) % uint64(len(r.addresses)))
	return DNSFailover(ctx, r.addresses, start, r.timeout, func(attempt context.Context, address string) (T, error) {
		return lookup(attempt, r.resolvers[address])
	})
}

func (r *FailoverResolver) LookupHost(ctx context.Context, name string) ([]string, error) {
	return resolverLookup(ctx, r, func(c context.Context, resolver *net.Resolver) ([]string, error) { return resolver.LookupHost(c, name) })
}

func (r *FailoverResolver) LookupAddr(ctx context.Context, name string) ([]string, error) {
	return resolverLookup(ctx, r, func(c context.Context, resolver *net.Resolver) ([]string, error) { return resolver.LookupAddr(c, name) })
}

func (r *FailoverResolver) LookupCNAME(ctx context.Context, name string) (string, error) {
	return resolverLookup(ctx, r, func(c context.Context, resolver *net.Resolver) (string, error) { return resolver.LookupCNAME(c, name) })
}

func (r *FailoverResolver) LookupNS(ctx context.Context, name string) ([]*net.NS, error) {
	return resolverLookup(ctx, r, func(c context.Context, resolver *net.Resolver) ([]*net.NS, error) { return resolver.LookupNS(c, name) })
}

func (r *FailoverResolver) LookupMX(ctx context.Context, name string) ([]*net.MX, error) {
	return resolverLookup(ctx, r, func(c context.Context, resolver *net.Resolver) ([]*net.MX, error) { return resolver.LookupMX(c, name) })
}

func (r *FailoverResolver) LookupTXT(ctx context.Context, name string) ([]string, error) {
	return resolverLookup(ctx, r, func(c context.Context, resolver *net.Resolver) ([]string, error) { return resolver.LookupTXT(c, name) })
}

func (r *FailoverResolver) LookupSRV(ctx context.Context, service, proto, name string) (string, []*net.SRV, error) {
	type result struct {
		cname   string
		records []*net.SRV
	}
	value, err := resolverLookup(ctx, r, func(c context.Context, resolver *net.Resolver) (result, error) {
		cname, records, err := resolver.LookupSRV(c, service, proto, name)
		return result{cname, records}, err
	})
	return value.cname, value.records, err
}
