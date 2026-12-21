package subdomain

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Method-Security/osintscan/utils"
	"github.com/miekg/dns"
	"github.com/palantir/witchcraft-go-logging/wlog/svclog/svc1log"
)

func positiveDNSResponse(t *testing.T, w dns.ResponseWriter, req *dns.Msg) {
	var answers []dns.RR
	if req.Question[0].Qtype == dns.TypeA {
		answers = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: req.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.ParseIP("192.0.2.10")}}
	}
	writeWildcardTestResponse(t, w, req, dns.RcodeSuccess, answers)
}

func TestResolverFailoverRetriesAndSkipsUnavailableResolver(t *testing.T) {
	for _, blackhole := range []bool{false, true} {
		name := "SERVFAIL"
		if blackhole {
			name = "dropped responses"
		}
		t.Run(name, func(t *testing.T) {
			var badQueries atomic.Int64
			bad := startWildcardTestDNSServer(t, func(w dns.ResponseWriter, req *dns.Msg) {
				badQueries.Add(1)
				if !blackhole {
					writeWildcardTestResponse(t, w, req, dns.RcodeServerFailure, nil)
				}
			})
			good := startWildcardTestDNSServer(t, func(w dns.ResponseWriter, req *dns.Msg) { positiveDNSResponse(t, w, req) })
			parent, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			ctx, closePool := utils.WithDNSConnectionPool(withResolverHealth(parent))
			defer closePool()
			addresses := []string{bad, good}
			resolvers := utils.GetResolvers(addresses, svc1log.FromContext(ctx))
			for i := 0; i < resolverFailureThreshold; i++ {
				if err := lookupWithFailover(ctx, "first.example.test", resolvers, addresses, 0); err != nil {
					t.Fatal(err)
				}
			}
			count := badQueries.Load()
			if count == 0 {
				t.Fatal("did not exercise the bad resolver")
			}
			if resolverAvailable(ctx, bad) {
				t.Fatal("bad resolver was not excluded")
			}
			if err := lookupWithFailover(ctx, "second.example.test", resolvers, addresses, 0); err != nil {
				t.Fatal(err)
			}
			if badQueries.Load() != count {
				t.Fatal("subsequent candidate retried excluded resolver")
			}
		})
	}
}

func TestResolverFailoverPreservesNXDOMAINAndDanglingCNAME(t *testing.T) {
	for _, cname := range []bool{false, true} {
		t.Run(map[bool]string{false: "NXDOMAIN", true: "dangling CNAME"}[cname], func(t *testing.T) {
			first := startWildcardTestDNSServer(t, func(w dns.ResponseWriter, req *dns.Msg) {
				if cname && req.Question[0].Qtype == dns.TypeCNAME {
					writeWildcardTestResponse(t, w, req, dns.RcodeSuccess, []dns.RR{&dns.CNAME{Hdr: dns.RR_Header{Name: req.Question[0].Name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 60}, Target: "missing.example.test."}})
					return
				}
				writeWildcardTestResponse(t, w, req, dns.RcodeNameError, nil, wildcardTestSOA())
			})
			var fallbackQueries atomic.Int64
			second := startWildcardTestDNSServer(t, func(w dns.ResponseWriter, req *dns.Msg) { fallbackQueries.Add(1); positiveDNSResponse(t, w, req) })
			ctx := withResolverHealth(context.Background())
			addresses := []string{first, second}
			err := lookupWithFailover(ctx, "host.example.test", utils.GetResolvers(addresses, svc1log.FromContext(ctx)), addresses, 0)
			if cname && err != nil {
				t.Fatal(err)
			}
			if !cname && !isDNSNotFound(err) {
				t.Fatalf("expected NXDOMAIN, got %v", err)
			}
			if fallbackQueries.Load() != 0 {
				t.Fatal("conclusive response unnecessarily retried")
			}
			if !resolverAvailable(ctx, first) {
				t.Fatal("conclusive resolver marked unhealthy")
			}
		})
	}
}

func TestActiveDiscoveryAllResolversFailReportsIncomplete(t *testing.T) {
	bad := startWildcardTestDNSServer(t, func(w dns.ResponseWriter, req *dns.Msg) {
		writeWildcardTestResponse(t, w, req, dns.RcodeServerFailure, nil)
	})
	found, err := getSubdomainsActive(context.Background(), "example.test", []string{"one", "two", "three"}, 3, 1, 1, 0, 0, []string{bad})
	if err == nil || !strings.Contains(err.Error(), "incomplete") {
		t.Fatalf("expected incomplete error, got %v, found %v", err, found)
	}
}

func TestWildcardResolverHealthCarriesIntoEnumeration(t *testing.T) {
	var badQueries atomic.Int64
	bad := startWildcardTestDNSServer(t, func(w dns.ResponseWriter, req *dns.Msg) {
		badQueries.Add(1)
		writeWildcardTestResponse(t, w, req, dns.RcodeServerFailure, nil)
	})
	good := startWildcardTestDNSServer(t, func(w dns.ResponseWriter, req *dns.Msg) {
		if req.Question[0].Name == "found.example.test." {
			positiveDNSResponse(t, w, req)
			return
		}
		writeWildcardTestResponse(t, w, req, dns.RcodeNameError, nil, wildcardTestSOA())
	})
	ctx := withResolverHealth(context.Background())
	addresses := []string{bad, good}
	for i := 0; i < resolverFailureThreshold; i++ {
		if _, err := detectWildcardDNSProfileWithResolvers(ctx, "example.test", 1, addresses); err != nil {
			t.Fatal(err)
		}
	}
	count := badQueries.Load()
	if err := lookupWithFailover(ctx, "found.example.test", utils.GetResolvers(addresses, svc1log.FromContext(ctx)), addresses, 0); err != nil {
		t.Fatal(err)
	}
	if badQueries.Load() != count {
		t.Fatal("enumeration retried resolver rejected by wildcard detection")
	}
}

func TestResolverFailoverParentCancellationDoesNotPoisonHealth(t *testing.T) {
	ctx, cancel := context.WithCancel(withResolverHealth(context.Background()))
	cancel()
	addresses := []string{"127.0.0.1:53"}
	err := lookupWithFailover(ctx, "example.test", utils.GetResolvers(addresses, svc1log.FromContext(ctx)), addresses, 0)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected cancellation, got %v", err)
	}
	if !resolverAvailable(ctx, addresses[0]) {
		t.Fatal("parent cancellation marked resolver unhealthy")
	}
}

func TestResolverHealthResetsOnSuccessAndRecoversAfterCooldown(t *testing.T) {
	ctx := withResolverHealth(context.Background())
	const address = "127.0.0.1:53"
	err := errors.New("temporary DNS failure")
	for i := 0; i < resolverFailureThreshold-1; i++ {
		failResolver(ctx, address, err)
	}
	if !resolverAvailable(ctx, address) {
		t.Fatal("isolated failures quarantined resolver too early")
	}
	resolverSucceeded(ctx, address)
	failResolver(ctx, address, err)
	if !resolverAvailable(ctx, address) {
		t.Fatal("success did not reset failure streak")
	}
	for i := 1; i < resolverFailureThreshold; i++ {
		failResolver(ctx, address, err)
	}
	if resolverAvailable(ctx, address) {
		t.Fatal("repeated failures did not quarantine resolver")
	}
	h := ctx.Value(resolverHealthKey{}).(*resolverHealth)
	h.mu.Lock()
	h.failed[address] = resolverFailure{consecutive: resolverFailureThreshold, retryAfter: time.Now().Add(-time.Second)}
	h.mu.Unlock()
	if !resolverAvailable(ctx, address) {
		t.Fatal("resolver did not recover after cooldown")
	}
	failResolver(ctx, address, err)
	if !resolverAvailable(ctx, address) {
		t.Fatal("cooldown did not reset failure streak")
	}
}
