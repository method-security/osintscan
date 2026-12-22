package subdomain

import (
	"context"
	"errors"
	"fmt"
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

func TestWildcardDegradedResolverRetiresAfterThreeProbes(t *testing.T) {
	for _, withFallback := range []bool{false, true} {
		t.Run(fmt.Sprintf("fallback=%t", withFallback), func(t *testing.T) {
			var degradedQueries atomic.Int64
			degraded := startWildcardTestDNSServer(t, func(w dns.ResponseWriter, req *dns.Msg) {
				degradedQueries.Add(1)
				if req.Question[0].Qtype == dns.TypeA {
					writeWildcardTestResponse(t, w, req, dns.RcodeNameError, nil, wildcardTestSOA())
					return
				}
				writeWildcardTestResponse(t, w, req, dns.RcodeServerFailure, nil)
			})
			ctx := withResolverHealth(context.Background())
			resolvers := []string{degraded}
			if withFallback {
				resolvers = append(resolvers, startWildcardTestDNSServer(t, func(w dns.ResponseWriter, req *dns.Msg) {
					writeWildcardTestResponse(t, w, req, dns.RcodeNameError, nil, wildcardTestSOA())
				}))
			}
			// Reuse the scan context, as recursive wildcard checks do. The first
			// two degraded probes retain the existing negative classification.
			for i := 0; i < resolverFailureThreshold; i++ {
				profile, err := detectWildcardDNSProfileWithResolvers(ctx, "example.test", 1, resolvers)
				if !withFallback && i == resolverFailureThreshold-1 {
					if err == nil || !strings.Contains(err.Error(), "no usable DNS resolvers") {
						t.Fatalf("expected exhaustion on final probe, got %v", err)
					}
				} else if err != nil || profile.HasAddresses() || profile.HasCNAMETargets() {
					t.Fatalf("unexpected negative probe result: %+v, %v", profile, err)
				}
			}
			if resolverAvailable(ctx, degraded) {
				t.Fatal("degraded resolver remained available after three failed probes")
			}
			before := degradedQueries.Load()
			if before != 3*resolverFailureThreshold {
				t.Fatalf("expected three record queries per probe, got %d", before)
			}
			_, err := detectWildcardDNSProfileWithResolvers(ctx, "example.test", 1, resolvers)
			if withFallback && (err != nil || !resolverAvailable(ctx, resolvers[1])) {
				t.Fatalf("healthy negative resolver was not preserved: %v", err)
			}
			if degradedQueries.Load() != before {
				t.Fatal("removed resolver received another wildcard query")
			}
		})
	}
}

func TestWildcardCleanProbeResetsDegradedFailureStreak(t *testing.T) {
	var degraded atomic.Bool
	degraded.Store(true)
	resolver := startWildcardTestDNSServer(t, func(w dns.ResponseWriter, req *dns.Msg) {
		if degraded.Load() && req.Question[0].Qtype != dns.TypeA {
			writeWildcardTestResponse(t, w, req, dns.RcodeServerFailure, nil)
			return
		}
		writeWildcardTestResponse(t, w, req, dns.RcodeNameError, nil, wildcardTestSOA())
	})
	ctx := withResolverHealth(context.Background())
	for _, partial := range []bool{true, true, false, true, true} {
		degraded.Store(partial)
		if _, err := detectWildcardDNSProfileWithResolvers(ctx, "example.test", 1, []string{resolver}); err != nil {
			t.Fatalf("clean negative did not reset failure streak: %v", err)
		}
	}
	if !resolverAvailable(ctx, resolver) {
		t.Fatal("resolver retired before three consecutive degraded probes")
	}
}

func TestWildcardTimeoutsRetirePartiallyResponsiveResolver(t *testing.T) {
	var queries atomic.Int64
	var dropped atomic.Int64
	partial := startWildcardTestDNSServer(t, func(w dns.ResponseWriter, req *dns.Msg) {
		queries.Add(1)
		if req.Question[0].Qtype == dns.TypeAAAA {
			dropped.Add(1)
			return // A real UDP timeout, followed by an unavailable TCP fallback.
		}
		writeWildcardTestResponse(t, w, req, dns.RcodeNameError, nil, wildcardTestSOA())
	})
	healthy := startWildcardTestDNSServer(t, func(w dns.ResponseWriter, req *dns.Msg) {
		writeWildcardTestResponse(t, w, req, dns.RcodeNameError, nil, wildcardTestSOA())
	})
	ctx, cancel := context.WithTimeout(withResolverHealth(context.Background()), 90*time.Second)
	defer cancel()
	started := time.Now()
	profile, err := detectWildcardDNSProfileWithResolvers(ctx, "example.test", 4, []string{partial, healthy})
	if err != nil || profile.HasAddresses() || profile.HasCNAMETargets() {
		t.Fatalf("healthy negative fallback did not complete wildcard detection: %+v, %v", profile, err)
	}
	if resolverAvailable(ctx, partial) || !resolverAvailable(ctx, healthy) {
		t.Fatal("expected only the partially responsive resolver to be retired")
	}
	if dropped.Load() != 3 || queries.Load() != 9 {
		t.Fatalf("expected exactly three partial probes and none on the fourth round; dropped=%d queries=%d", dropped.Load(), queries.Load())
	}
	t.Logf("four wildcard rounds completed in %s; partial resolver stopped after three timeouts", time.Since(started))
}

func TestResolverFailoverPreservesAnsweredFamilyAtDeadline(t *testing.T) {
	for _, family := range []uint16{dns.TypeA, dns.TypeAAAA} {
		t.Run(dns.TypeToString[family], func(t *testing.T) {
			t.Parallel()
			var dropped atomic.Int64
			server := startWildcardTestDNSServer(t, func(w dns.ResponseWriter, req *dns.Msg) {
				if req.Question[0].Qtype != family {
					dropped.Add(1)
					return
				}
				h := dns.RR_Header{Name: req.Question[0].Name, Rrtype: family, Class: dns.ClassINET, Ttl: 60}
				var answer dns.RR = &dns.A{Hdr: h, A: net.ParseIP("192.0.2.10")}
				if family == dns.TypeAAAA {
					answer = &dns.AAAA{Hdr: h, AAAA: net.ParseIP("2001:db8::10")}
				}
				writeWildcardTestResponse(t, w, req, dns.RcodeSuccess, []dns.RR{answer})
			})
			ctx := withResolverHealth(context.Background())
			// One prior failure below removal ensures a false timeout cannot
			// silently penalize a resolver that returned a usable address.
			for i := 0; i < resolverFailureThreshold-1; i++ {
				failResolver(ctx, server, fmt.Errorf("prior failure"))
			}
			resolvers := utils.GetResolvers([]string{server}, svc1log.FromContext(ctx))
			if err := lookupWithFailover(ctx, "partial.example.test", resolvers, []string{server}, 0); err != nil {
				t.Fatalf("lost live subdomain when sibling timed out: %v", err)
			}
			failResolver(ctx, server, fmt.Errorf("subsequent failure"))
			if !resolverAvailable(ctx, server) {
				t.Fatal("partial success failed to reset resolver health")
			}
			if dropped.Load() == 0 {
				t.Fatal("test did not exercise an unanswered sibling query")
			}
		})
	}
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
			parent, cancel := context.WithTimeout(context.Background(), time.Duration(resolverFailureThreshold+2)*resolverAttemptTimeout)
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

func TestLargeNoHitScanKeepsHealthyResolver(t *testing.T) {
	for _, code := range []int{dns.RcodeNameError, dns.RcodeSuccess} {
		t.Run(dns.RcodeToString[code], func(t *testing.T) {
			var cnameQueries atomic.Int64
			server := startWildcardTestDNSServer(t, func(w dns.ResponseWriter, req *dns.Msg) {
				if req.Question[0].Name == "live.example.test." {
					positiveDNSResponse(t, w, req)
					return
				}
				if req.Question[0].Qtype == dns.TypeCNAME {
					cnameQueries.Add(1)
				}
				writeWildcardTestResponse(t, w, req, code, nil, wildcardTestSOA())
			})
			words := make([]string, 1000)
			for i := range words {
				words[i] = fmt.Sprintf("missing%d", i)
			}
			ctx, cancel := context.WithTimeout(withResolverHealth(context.Background()), 30*time.Second)
			defer cancel()
			started := time.Now()
			// Isolate enumeration here; wildcard classification has its own
			// SOA/NXDOMAIN, NODATA, SERVFAIL, and inconclusive-response tests.
			found, err := getSubdomainsActive(ctx, "example.test", words, 100, 1, 1, 0, 0, []string{server})
			if err != nil || len(found) != 0 {
				t.Fatalf("ordinary no-hits became findings or errors: found=%v error=%v", found, err)
			}
			if cnameQueries.Load() != int64(len(words)) {
				t.Fatalf("checked CNAME for %d candidates, want %d", cnameQueries.Load(), len(words))
			}
			if !resolverAvailable(ctx, server) {
				t.Fatal("healthy resolver removed after ordinary no-hits")
			}
			addresses := []string{server}
			if err := lookupWithFailover(ctx, "live.example.test", utils.GetResolvers(addresses, svc1log.FromContext(ctx)), addresses, 0); err != nil {
				t.Fatalf("healthy resolver could not discover a live name after no-hits: %v", err)
			}
			t.Logf("checked %d no-hit candidates and a live name in %s", len(words), time.Since(started))
		})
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

func TestResolverHealthResetsOnSuccessButRemovalLastsForScan(t *testing.T) {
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
	resolverSucceeded(ctx, address)
	failResolver(ctx, address, err)
	if resolverAvailable(ctx, address) {
		t.Fatal("late success re-enabled a removed resolver")
	}
	if !resolverAvailable(withResolverHealth(context.Background()), address) {
		t.Fatal("new scan inherited a removed resolver")
	}
}

func TestConcurrentDiscoveryPreservesEveryCandidateDuringFailover(t *testing.T) {
	var badQueries atomic.Int64
	bad := startWildcardTestDNSServer(t, func(w dns.ResponseWriter, req *dns.Msg) {
		badQueries.Add(1)
		writeWildcardTestResponse(t, w, req, dns.RcodeServerFailure, nil)
	})
	good := startWildcardTestDNSServer(t, func(w dns.ResponseWriter, req *dns.Msg) { positiveDNSResponse(t, w, req) })
	words := make([]string, 500)
	for i := range words {
		words[i] = fmt.Sprintf("host%d", i)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	found, err := getSubdomainsActive(ctx, "example.test", words, 100, 1, 1, 0, 0, []string{bad, good})
	if err != nil {
		t.Fatal(err)
	}
	seen := make(map[string]bool)
	for _, name := range found {
		seen[name] = true
	}
	for _, word := range words {
		if !seen[word+".example.test"] {
			t.Errorf("lost candidate %s during failover", word)
		}
	}
	if len(found) != len(words) {
		t.Fatalf("got %d results, want %d", len(found), len(words))
	}
	if badQueries.Load() == 0 {
		t.Fatal("did not exercise failed resolver")
	}
}

func TestCNAMETransportFailureRetriesCandidate(t *testing.T) {
	first := startWildcardTestDNSServer(t, func(w dns.ResponseWriter, req *dns.Msg) {
		if req.Question[0].Qtype == dns.TypeCNAME {
			writeWildcardTestResponse(t, w, req, dns.RcodeServerFailure, nil)
			return
		}
		writeWildcardTestResponse(t, w, req, dns.RcodeNameError, nil, wildcardTestSOA())
	})
	second := startWildcardTestDNSServer(t, func(w dns.ResponseWriter, req *dns.Msg) { positiveDNSResponse(t, w, req) })
	ctx := withResolverHealth(context.Background())
	addresses := []string{first, second}
	if err := lookupWithFailover(ctx, "host.example.test", utils.GetResolvers(addresses, svc1log.FromContext(ctx)), addresses, 0); err != nil {
		t.Fatalf("CNAME failure silently lost candidate instead of failing over: %v", err)
	}
}

func TestIncompleteDiscoveryRetainsEarlierFindings(t *testing.T) {
	resolver := startWildcardTestDNSServer(t, func(w dns.ResponseWriter, req *dns.Msg) {
		if req.Question[0].Name == "found.example.test." {
			positiveDNSResponse(t, w, req)
			return
		}
		writeWildcardTestResponse(t, w, req, dns.RcodeServerFailure, nil)
	})
	found, err := getSubdomainsActive(context.Background(), "example.test", []string{"found", "unresolved"}, 1, 1, 1, 0, 0, []string{resolver})
	if err == nil || !strings.Contains(err.Error(), "incomplete") {
		t.Fatalf("expected incomplete report, got %v", err)
	}
	if len(found) != 1 || found[0] != "found.example.test" {
		t.Fatalf("lost usable partial results: %v", found)
	}
}

func TestNegativeAddressResponseResetsFailuresBeforeCNAMECheck(t *testing.T) {
	first := startWildcardTestDNSServer(t, func(w dns.ResponseWriter, req *dns.Msg) {
		if req.Question[0].Qtype == dns.TypeCNAME {
			writeWildcardTestResponse(t, w, req, dns.RcodeServerFailure, nil)
			return
		}
		writeWildcardTestResponse(t, w, req, dns.RcodeNameError, nil, wildcardTestSOA())
	})
	second := startWildcardTestDNSServer(t, func(w dns.ResponseWriter, req *dns.Msg) {
		positiveDNSResponse(t, w, req)
	})
	ctx := withResolverHealth(context.Background())
	for i := 0; i < resolverFailureThreshold-1; i++ {
		failResolver(ctx, first, errors.New("earlier failure"))
	}
	addresses := []string{first, second}
	if err := lookupWithFailover(ctx, "host.example.test", utils.GetResolvers(addresses, svc1log.FromContext(ctx)), addresses, 0); err != nil {
		t.Fatalf("CNAME failure did not fail over: %v", err)
	}
	if !resolverAvailable(ctx, first) {
		t.Fatal("valid address response did not interrupt the failure streak")
	}
	// The failed CNAME query starts a new streak after the valid NXDOMAIN.
	failResolver(ctx, first, errors.New("next failure"))
	if !resolverAvailable(ctx, first) {
		t.Fatal("resolver was removed before three consecutive failures")
	}
	failResolver(ctx, first, errors.New("third failure"))
	if resolverAvailable(ctx, first) {
		t.Fatal("CNAME failure was not counted toward the new streak")
	}
}

func TestRemovedResolverOnlyReturnsInNewScan(t *testing.T) {
	var recovered atomic.Bool
	var queries atomic.Int64
	address := startWildcardTestDNSServer(t, func(w dns.ResponseWriter, req *dns.Msg) {
		queries.Add(1)
		if recovered.Load() {
			positiveDNSResponse(t, w, req)
			return
		}
		writeWildcardTestResponse(t, w, req, dns.RcodeServerFailure, nil)
	})
	ctx := withResolverHealth(context.Background())
	addresses := []string{address}
	resolvers := utils.GetResolvers(addresses, svc1log.FromContext(ctx))
	for i := 0; i < resolverFailureThreshold; i++ {
		if err := lookupWithFailover(ctx, "host.example.test", resolvers, addresses, 0); err == nil {
			t.Fatal("failed resolver returned success")
		}
	}
	if resolverAvailable(ctx, address) {
		t.Fatal("resolver was not quarantined")
	}
	recovered.Store(true)
	before := queries.Load()
	for i := 0; i < 20; i++ {
		if err := lookupWithFailover(ctx, "host.example.test", resolvers, addresses, 0); err == nil {
			t.Fatal("removed resolver returned to rotation within the scan")
		}
	}
	if queries.Load() != before {
		t.Fatal("removed resolver received more DNS queries")
	}
	freshScan := withResolverHealth(context.Background())
	if err := lookupWithFailover(freshScan, "host.example.test", resolvers, addresses, 0); err != nil {
		t.Fatalf("new scan did not retry recovered resolver: %v", err)
	}
}

func TestResolverFailoverPreservesTCPFallback(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	packet, err := net.ListenPacket("udp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = packet.Close() })
	var tcpQueries atomic.Int64
	udp := &dns.Server{PacketConn: packet, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
		response := new(dns.Msg)
		response.SetReply(req)
		response.Truncated = true
		if err := w.WriteMsg(response); err != nil {
			t.Error(err)
		}
	})}
	tcp := &dns.Server{Listener: listener, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
		tcpQueries.Add(1)
		positiveDNSResponse(t, w, req)
	})}
	for _, server := range []*dns.Server{udp, tcp} {
		go func() {
			if err := server.ActivateAndServe(); err != nil {
				t.Error(err)
			}
		}()
		t.Cleanup(func() { _ = server.Shutdown() })
	}
	ctx, closePool := utils.WithDNSConnectionPool(withResolverHealth(context.Background()))
	defer closePool()
	addresses := []string{listener.Addr().String()}
	if err := lookupWithFailover(ctx, "host.example.test", utils.GetResolvers(addresses, svc1log.FromContext(ctx)), addresses, 0); err != nil {
		t.Fatal(err)
	}
	if tcpQueries.Load() == 0 {
		t.Fatal("truncated response did not fall back to TCP")
	}
	if !resolverAvailable(ctx, addresses[0]) {
		t.Fatal("TCP fallback marked healthy resolver unavailable")
	}
}
