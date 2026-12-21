package utils

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/palantir/witchcraft-go-logging/wlog/svclog/svc1log"
)

func failoverTestServer(t *testing.T, handler dns.HandlerFunc) string {
	t.Helper()
	packet, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &dns.Server{PacketConn: packet, Handler: handler}
	go func() {
		if err := server.ActivateAndServe(); err != nil {
			t.Error(err)
		}
	}()
	t.Cleanup(func() { _ = server.Shutdown() })
	return packet.LocalAddr().String()
}

func failoverAnswer(t *testing.T, w dns.ResponseWriter, req *dns.Msg, code int) {
	t.Helper()
	response := new(dns.Msg)
	response.SetReply(req)
	response.RecursionAvailable = true
	response.Rcode = code
	if code == dns.RcodeSuccess {
		h := dns.RR_Header{Name: req.Question[0].Name, Rrtype: req.Question[0].Qtype, Class: dns.ClassINET, Ttl: 60}
		switch h.Rrtype {
		case dns.TypeA:
			response.Answer = []dns.RR{&dns.CNAME{Hdr: dns.RR_Header{Name: h.Name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET}, Target: "target.example.test."}, &dns.A{Hdr: dns.RR_Header{Name: "target.example.test.", Rrtype: dns.TypeA, Class: dns.ClassINET}, A: net.ParseIP("192.0.2.10")}}
		case dns.TypePTR:
			response.Answer = []dns.RR{&dns.PTR{Hdr: h, Ptr: "ptr.example.test."}}
		case dns.TypeNS:
			response.Answer = []dns.RR{&dns.NS{Hdr: h, Ns: "ns.example.test."}}
		case dns.TypeMX:
			response.Answer = []dns.RR{&dns.MX{Hdr: h, Mx: "mail.example.test.", Preference: 10}}
		case dns.TypeTXT:
			response.Answer = []dns.RR{&dns.TXT{Hdr: h, Txt: []string{"answer"}}}
		case dns.TypeSRV:
			response.Answer = []dns.RR{&dns.SRV{Hdr: h, Target: "service.example.test.", Port: 443}}
		}
	}
	if err := w.WriteMsg(response); err != nil {
		t.Error(err)
	}
}

func TestFailoverResolverAllLookupTypesRemoveBadServer(t *testing.T) {
	for _, kind := range []string{"host", "ptr", "cname", "ns", "mx", "txt", "srv"} {
		t.Run(kind, func(t *testing.T) {
			var badQueries atomic.Int64
			bad := failoverTestServer(t, func(w dns.ResponseWriter, r *dns.Msg) {
				badQueries.Add(1)
				failoverAnswer(t, w, r, dns.RcodeServerFailure)
			})
			good := failoverTestServer(t, func(w dns.ResponseWriter, r *dns.Msg) { failoverAnswer(t, w, r, dns.RcodeSuccess) })
			ctx := WithDNSResolverHealth(context.Background())
			resolver := NewFailoverResolver(ctx, []string{bad, good})
			lookup := func() (bool, error) {
				switch kind {
				case "host":
					v, e := resolver.LookupHost(ctx, "host.example.test.")
					return len(v) > 0, e
				case "ptr":
					v, e := resolver.LookupAddr(ctx, "192.0.2.10")
					return len(v) > 0, e
				case "cname":
					v, e := resolver.LookupCNAME(ctx, "host.example.test.")
					return v == "target.example.test.", e
				case "ns":
					v, e := resolver.LookupNS(ctx, "example.test.")
					return len(v) > 0, e
				case "mx":
					v, e := resolver.LookupMX(ctx, "example.test.")
					return len(v) > 0, e
				case "txt":
					v, e := resolver.LookupTXT(ctx, "example.test.")
					return len(v) > 0, e
				default:
					_, v, e := resolver.LookupSRV(ctx, "svc", "tcp", "example.test.")
					return len(v) > 0, e
				}
			}
			for i := 0; i < 5; i++ {
				if ok, err := lookup(); err != nil || !ok {
					t.Fatalf("lost %s result: %v", kind, err)
				}
			}
			if DNSResolverAvailable(ctx, bad) {
				t.Fatal("bad server was not removed after three failures")
			}
			before := badQueries.Load()
			for i := 0; i < 6; i++ {
				if ok, err := lookup(); err != nil || !ok {
					t.Fatalf("healthy resolver failed: %v", err)
				}
			}
			if badQueries.Load() != before {
				t.Fatal("removed server was selected again")
			}
			another := NewFailoverResolver(ctx, []string{bad, good})
			if _, err := another.LookupHost(ctx, "host.example.test."); err != nil {
				t.Fatal(err)
			}
			if badQueries.Load() != before {
				t.Fatal("new wrapper lost command-scoped health")
			}
			fresh := NewFailoverResolver(context.Background(), []string{bad, good})
			if _, err := fresh.LookupHost(context.Background(), "host.example.test."); err != nil {
				t.Fatal(err)
			}
			if badQueries.Load() == before {
				t.Fatal("fresh command inherited old removals")
			}
		})
	}
}

func TestDNSFailoverNegativeResponseIsConclusive(t *testing.T) {
	var fallback atomic.Int64
	negative := failoverTestServer(t, func(w dns.ResponseWriter, r *dns.Msg) { failoverAnswer(t, w, r, dns.RcodeNameError) })
	good := failoverTestServer(t, func(w dns.ResponseWriter, r *dns.Msg) { fallback.Add(1); failoverAnswer(t, w, r, dns.RcodeSuccess) })
	ctx := WithDNSResolverHealth(context.Background())
	for i := 0; i < 5; i++ {
		_, err := DNSFailover(ctx, []string{negative, good}, 0, DNSAttemptTimeout, func(c context.Context, address string) ([]string, error) {
			return GetResolver(address, svc1log.FromContext(ctx)).LookupHost(c, "missing.example.test.")
		})
		if !DNSIsNotFound(err) {
			t.Fatalf("negative response lost: %v", err)
		}
	}
	if fallback.Load() != 0 || !DNSResolverAvailable(ctx, negative) {
		t.Fatal("valid negatives triggered failover/removal")
	}
}

func TestDNSFailoverTimeoutRetriesAndCancellationDoesNotRemove(t *testing.T) {
	bad := failoverTestServer(t, func(dns.ResponseWriter, *dns.Msg) {})
	good := failoverTestServer(t, func(w dns.ResponseWriter, r *dns.Msg) { failoverAnswer(t, w, r, dns.RcodeSuccess) })
	ctx := WithDNSResolverHealth(context.Background())
	value, err := DNSFailover(ctx, []string{bad, good}, 0, 100*time.Millisecond, func(c context.Context, address string) ([]string, error) {
		return GetResolver(address, svc1log.FromContext(ctx)).LookupHost(c, "host.example.test.")
	})
	if err != nil || len(value) == 0 {
		t.Fatalf("timeout did not fail over: %v", err)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	for i := 0; i < 5; i++ {
		_, err = DNSFailover(canceled, []string{bad}, 0, DNSAttemptTimeout, func(context.Context, string) (bool, error) {
			t.Error("called lookup after cancellation")
			return false, nil
		})
		if err != context.Canceled {
			t.Fatalf("lost cancellation: %v", err)
		}
	}
	if !DNSResolverAvailable(ctx, bad) {
		t.Fatal("caller cancellation removed resolver")
	}
}

func TestFailoverResolverPreservesAnsweredAddressFamily(t *testing.T) {
	for _, family := range []uint16{dns.TypeA, dns.TypeAAAA} {
		t.Run(dns.TypeToString[family], func(t *testing.T) {
			var dropped atomic.Int64
			server := failoverTestServer(t, func(w dns.ResponseWriter, req *dns.Msg) {
				if req.Question[0].Qtype != family {
					dropped.Add(1)
					return // The sibling family never answers.
				}
				response := new(dns.Msg)
				response.SetReply(req)
				h := dns.RR_Header{Name: req.Question[0].Name, Rrtype: family, Class: dns.ClassINET, Ttl: 60}
				if family == dns.TypeA {
					response.Answer = []dns.RR{&dns.A{Hdr: h, A: net.ParseIP("192.0.2.10")}}
				} else {
					response.Answer = []dns.RR{&dns.AAAA{Hdr: h, AAAA: net.ParseIP("2001:db8::10")}}
				}
				_ = w.WriteMsg(response)
			})
			ctx := WithDNSResolverHealth(context.Background())
			resolver := NewFailoverResolver(ctx, []string{server}, 100*time.Millisecond)
			for i := 0; i < DNSResolverFailureThreshold+1; i++ {
				addresses, err := resolver.LookupHost(ctx, "partial.example.test.")
				if err != nil || len(addresses) != 1 {
					t.Fatalf("discarded answered family: addresses=%v error=%v", addresses, err)
				}
			}
			if !DNSResolverAvailable(ctx, server) {
				t.Fatal("resolver with valid addresses was removed")
			}
			if dropped.Load() == 0 {
				t.Fatal("test did not exercise an unanswered sibling query")
			}
		})
	}
}
