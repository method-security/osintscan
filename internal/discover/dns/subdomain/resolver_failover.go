package subdomain

import (
	"context"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/Method-Security/osintscan/utils"
	"github.com/palantir/witchcraft-go-logging/wlog/svclog/svc1log"
)

const (
	resolverAttemptTimeout   = 5 * time.Second
	resolverFailureThreshold = 3
	resolverCooldown         = 30 * time.Second
)

type resolverHealthKey struct{}
type resolverFailure struct {
	consecutive int
	retryAfter  time.Time
}

// Health is scoped to one scan, including wildcard checks and recursive depths.
// Repeated failures temporarily quarantine a resolver; successful responses reset its streak.
type resolverHealth struct {
	mu     sync.Mutex
	failed map[string]resolverFailure
}

func withResolverHealth(ctx context.Context) context.Context {
	if _, ok := ctx.Value(resolverHealthKey{}).(*resolverHealth); ok {
		return ctx
	}
	return context.WithValue(ctx, resolverHealthKey{}, &resolverHealth{failed: make(map[string]resolverFailure)})
}

func resolverAvailable(ctx context.Context, address string) bool {
	h, ok := ctx.Value(resolverHealthKey{}).(*resolverHealth)
	if !ok {
		return true
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	address = utils.NormalizeDNSAddress(address)
	state := h.failed[address]
	if !state.retryAfter.IsZero() && !time.Now().Before(state.retryAfter) {
		delete(h.failed, address)
		return true
	}
	return state.retryAfter.IsZero()
}

func failResolver(ctx context.Context, address string, err error) {
	if ctx.Err() != nil {
		return
	}
	h, ok := ctx.Value(resolverHealthKey{}).(*resolverHealth)
	if !ok {
		return
	}
	address = utils.NormalizeDNSAddress(address)
	h.mu.Lock()
	state := h.failed[address]
	alreadyFailed := !state.retryAfter.IsZero()
	state.consecutive++
	if !alreadyFailed && state.consecutive >= resolverFailureThreshold {
		state.retryAfter = time.Now().Add(resolverCooldown)
	}
	h.failed[address] = state
	h.mu.Unlock()
	if !alreadyFailed && !state.retryAfter.IsZero() {
		svc1log.FromContext(ctx).Warn("Temporarily skipping DNS resolver after repeated failures",
			svc1log.SafeParam("resolver", address), svc1log.SafeParam("error", err.Error()))
	}
}

func resolverSucceeded(ctx context.Context, address string) {
	h, ok := ctx.Value(resolverHealthKey{}).(*resolverHealth)
	if !ok {
		return
	}
	h.mu.Lock()
	delete(h.failed, utils.NormalizeDNSAddress(address))
	h.mu.Unlock()
}

// Retry the same candidate on another resolver for transport/server failures.
// NXDOMAIN remains a conclusive negative (with the existing dangling-CNAME check).
func lookupWithFailover(ctx context.Context, host string, resolvers []*net.Resolver, rawResolvers []string, start int) error {
	var lastErr error
	for offset := 0; offset < len(resolvers); offset++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		index := (start + offset) % len(resolvers)
		resolver := resolvers[index]
		address := rawResolvers[index%len(rawResolvers)]
		if resolver.Dial != nil && !resolverAvailable(ctx, address) {
			continue
		}
		release := func() {}
		if resolver.Dial != nil {
			var err error
			release, err = utils.AcquireDNSLookupCapacity(ctx, address)
			if err != nil {
				return err
			}
			// Another worker may have marked this resolver while we waited.
			if !resolverAvailable(ctx, address) {
				release()
				continue
			}
		}
		attempt, cancel := context.WithTimeout(ctx, resolverAttemptTimeout)
		_, err := resolver.LookupHost(attempt, utils.AbsoluteLookupName(host))
		if isDNSNotFound(err) {
			targets, cnameErr := lookupCNAMEsContext(attempt, host, address)
			if cnameErr != nil {
				err = cnameErr
			} else if len(targets) > 0 {
				err = nil
			}
		}
		cancel()
		release()
		if err == nil || isDNSNotFound(err) {
			resolverSucceeded(ctx, address)
			return err
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		lastErr = err
		if resolver.Dial != nil {
			failResolver(ctx, address, err)
		}
	}
	if lastErr != nil {
		return fmt.Errorf("no usable DNS resolver for %s: %w", host, lastErr)
	}
	return fmt.Errorf("no usable DNS resolver for %s", host)
}
