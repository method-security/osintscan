package subdomain

import (
	"context"
	"fmt"
	"net"
	"time"

	"github.com/Method-Security/osintscan/utils"
)

const (
	resolverAttemptTimeout   = utils.DNSAttemptTimeout
	resolverTransportTimeout = 10 * time.Second
	resolverExchangeTimeout  = 2 * resolverTransportTimeout
	resolverFailureThreshold = utils.DNSResolverFailureThreshold
)

func withResolverHealth(ctx context.Context) context.Context { return utils.WithDNSResolverHealth(ctx) }
func resolverAvailable(ctx context.Context, address string) bool {
	return utils.DNSResolverAvailable(ctx, address)
}
func failResolver(ctx context.Context, address string, err error) {
	utils.DNSResolverFailed(ctx, address, err)
}
func resolverSucceeded(ctx context.Context, address string) { utils.DNSResolverSucceeded(ctx, address) }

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
		cancel()
		if isDNSNotFound(err) {
			// Record the successful negative response before the separate CNAME
			// lookup, which can fail or finish after other workers' requests.
			if resolver.Dial != nil {
				resolverSucceeded(ctx, address)
			}
			var targets []string
			var cnameErr error
			if resolver.Dial == nil {
				targets, cnameErr = lookupSystemCNAMEs(ctx, host, rawResolvers, start)
			} else {
				// A slow negative address lookup must not consume the CNAME budget.
				cnameCtx, cancelCNAME := context.WithTimeout(ctx, resolverExchangeTimeout)
				targets, cnameErr = lookupCNAMEsContext(cnameCtx, host, address)
				cancelCNAME()
			}
			if cnameErr != nil {
				err = cnameErr
			} else if len(targets) > 0 {
				err = nil
			}
		}
		release()
		if err == nil || isDNSNotFound(err) {
			if resolver.Dial != nil {
				resolverSucceeded(ctx, address)
			}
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

// The OS address resolver is a single resolver, but resolv.conf can contain
// multiple servers. Raw CNAME queries need their own failover over that list.
func lookupSystemCNAMEs(ctx context.Context, host string, addresses []string, start int) ([]string, error) {
	var lastErr error
	for offset := 0; offset < len(addresses); offset++ {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		address := addresses[(start+offset)%len(addresses)]
		if address == "" {
			continue
		}
		if !resolverAvailable(ctx, address) {
			continue
		}
		release, err := utils.AcquireDNSLookupCapacity(ctx, address)
		if err != nil {
			return nil, err
		}
		if !resolverAvailable(ctx, address) {
			release()
			continue
		}
		attempt, cancel := context.WithTimeout(ctx, resolverExchangeTimeout)
		targets, err := lookupCNAMEsContext(attempt, host, address)
		cancel()
		release()
		if err == nil {
			resolverSucceeded(ctx, address)
			return targets, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		lastErr = err
		failResolver(ctx, address, err)
	}
	// Preserve system lookup behavior when no raw server could be discovered.
	if len(nonEmptyRawResolvers(addresses)) == 0 {
		return nil, nil
	}
	if lastErr != nil {
		return nil, fmt.Errorf("no usable system DNS server for CNAME lookup: %w", lastErr)
	}
	return nil, fmt.Errorf("no usable system DNS server for CNAME lookup")
}
