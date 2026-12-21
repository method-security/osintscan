package subdomain

import (
	"context"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Method-Security/osintscan/utils"
	"github.com/miekg/dns"
	"github.com/palantir/witchcraft-go-logging/wlog/svclog/svc1log"
)

func startDualTransportDNS(t *testing.T, udpHandler, tcpHandler dns.HandlerFunc) string {
	t.Helper()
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
	servers := []*dns.Server{{PacketConn: packet, Handler: udpHandler}, {Listener: listener, Handler: tcpHandler}}
	for _, server := range servers {
		go func() {
			if err := server.ActivateAndServe(); err != nil {
				t.Error(err)
			}
		}()
		t.Cleanup(func() { _ = server.Shutdown() })
	}
	return listener.Addr().String()
}

func danglingCNAMEAnswer(t *testing.T, w dns.ResponseWriter, req *dns.Msg) {
	t.Helper()
	writeWildcardTestResponse(t, w, req, dns.RcodeSuccess, []dns.RR{&dns.CNAME{
		Hdr:    dns.RR_Header{Name: req.Question[0].Name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 60},
		Target: "missing.example.test.",
	}})
}

func TestWildcardRecordsReachTCPWhenUDPIsSilent(t *testing.T) {
	var tcpQueries atomic.Int64
	address := startDualTransportDNS(t, func(dns.ResponseWriter, *dns.Msg) {}, func(w dns.ResponseWriter, req *dns.Msg) {
		tcpQueries.Add(1)
		writeWildcardTestResponse(t, w, req, dns.RcodeNameError, nil, wildcardTestSOA())
	})
	ctx, cancel := context.WithTimeout(context.Background(), 3*resolverExchangeTimeout)
	defer cancel()
	profile, err := detectWildcardDNSProfileWithResolvers(ctx, "example.test", 1, []string{address})
	if err != nil {
		t.Fatal(err)
	}
	if profile.HasAddresses() || profile.HasCNAMETargets() {
		t.Fatalf("unexpected wildcard: %+v", profile)
	}
	if tcpQueries.Load() != 3 {
		t.Fatalf("expected all three records to reach TCP, got %d", tcpQueries.Load())
	}
}

func TestCNAMEReachesTCPWhenUDPIsSilent(t *testing.T) {
	address := startDualTransportDNS(t, func(dns.ResponseWriter, *dns.Msg) {}, func(w dns.ResponseWriter, req *dns.Msg) {
		// A response after the old five-second TCP limit must still be accepted.
		time.Sleep(6 * time.Second)
		danglingCNAMEAnswer(t, w, req)
	})
	ctx, cancel := context.WithTimeout(context.Background(), resolverExchangeTimeout)
	defer cancel()
	targets, err := lookupCNAMEsContext(ctx, "host.example.test", address)
	if err != nil {
		t.Fatal(err)
	}
	if len(targets) != 1 || targets[0] != "missing.example.test" {
		t.Fatalf("lost TCP CNAME: %v", targets)
	}
}

func TestSlowNXDOMAINDoesNotConsumeCNAMEDeadline(t *testing.T) {
	address := startWildcardTestDNSServer(t, func(w dns.ResponseWriter, req *dns.Msg) {
		if req.Question[0].Qtype == dns.TypeCNAME {
			time.Sleep(1500 * time.Millisecond)
			danglingCNAMEAnswer(t, w, req)
			return
		}
		time.Sleep(4 * time.Second)
		writeWildcardTestResponse(t, w, req, dns.RcodeNameError, nil, wildcardTestSOA())
	})
	ctx, cancel := context.WithTimeout(withResolverHealth(context.Background()), 15*time.Second)
	defer cancel()
	addresses := []string{address}
	if err := lookupWithFailover(ctx, "host.example.test", utils.GetResolvers(addresses, svc1log.FromContext(ctx)), addresses, 0); err != nil {
		t.Fatalf("slow negative consumed dangling-CNAME deadline: %v", err)
	}
}

func TestSystemCNAMEFallbackUsesAdditionalNameservers(t *testing.T) {
	first := startWildcardTestDNSServer(t, func(w dns.ResponseWriter, req *dns.Msg) {
		writeWildcardTestResponse(t, w, req, dns.RcodeServerFailure, nil)
	})
	var secondQueries atomic.Int64
	second := startWildcardTestDNSServer(t, func(w dns.ResponseWriter, req *dns.Msg) {
		secondQueries.Add(1)
		danglingCNAMEAnswer(t, w, req)
	})
	ctx := withResolverHealth(context.Background())
	for i := 0; i < resolverFailureThreshold; i++ {
		targets, err := lookupSystemCNAMEs(ctx, "host.example.test", []string{first, second}, 0)
		if err != nil {
			t.Fatal(err)
		}
		if len(targets) != 1 || targets[0] != "missing.example.test" {
			t.Fatalf("lost fallback CNAME: %v", targets)
		}
	}
	if secondQueries.Load() != resolverFailureThreshold {
		t.Fatal("did not query fallback nameserver")
	}
	if resolverAvailable(ctx, first) {
		t.Fatal("fallback success incorrectly reset failed first nameserver")
	}
	if !resolverAvailable(ctx, second) {
		t.Fatal("healthy fallback was quarantined")
	}
}

func TestUnresolvedSiblingsDoNotStopDeeperDiscovery(t *testing.T) {
	address := startWildcardTestDNSServer(t, func(w dns.ResponseWriter, req *dns.Msg) {
		if strings.HasPrefix(req.Question[0].Name, "broken.") {
			writeWildcardTestResponse(t, w, req, dns.RcodeServerFailure, nil)
			return
		}
		positiveDNSResponse(t, w, req)
	})
	found, err := getSubdomainsActive(context.Background(), "example.test", []string{"good", "broken"}, 1, 3, 1, 0, 0, []string{address})
	if err == nil || strings.Count(err.Error(), "DNS discovery incomplete") != 3 {
		t.Fatalf("expected accumulated errors from all three depths, got %v", err)
	}
	for _, want := range []string{"good.example.test", "good.good.example.test", "good.good.good.example.test"} {
		present := false
		for _, name := range found {
			if name == want {
				present = true
			}
		}
		if !present {
			t.Errorf("lost deeper discovery %s: %v", want, found)
		}
	}
}

func TestDelayedUDPAnswerSurvivesUnavailableTCP(t *testing.T) {
	address := startWildcardTestDNSServer(t, func(w dns.ResponseWriter, req *dns.Msg) {
		// Exercise responses beyond the old five-second UDP limit.
		time.Sleep(6 * time.Second)
		if req.Question[0].Qtype == dns.TypeCNAME {
			danglingCNAMEAnswer(t, w, req)
			return
		}
		positiveDNSResponse(t, w, req)
	})
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	status, profile, failed, _, err := queryWildcardDNSRecord(ctx, "host.example.test", address, dns.TypeA)
	if err != nil || failed || status != wildcardProbePositive || !profile.HasAddresses() {
		t.Fatalf("discarded delayed UDP wildcard answer: status=%v failed=%t err=%v", status, failed, err)
	}
	cnameCtx, cancelCNAME := context.WithTimeout(ctx, resolverExchangeTimeout)
	defer cancelCNAME()
	targets, err := lookupCNAMEsContext(cnameCtx, "host.example.test", address)
	if err != nil || len(targets) != 1 {
		t.Fatalf("discarded delayed UDP CNAME answer: targets=%v err=%v", targets, err)
	}
}

func TestCustomAddressLookupAcceptsResponsesAfterFiveSeconds(t *testing.T) {
	for _, kind := range []string{"A", "AAAA", "NXDOMAIN", "dangling CNAME"} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			var cnameQueries atomic.Int64
			address := startWildcardTestDNSServer(t, func(w dns.ResponseWriter, req *dns.Msg) {
				if req.Question[0].Qtype == dns.TypeCNAME {
					cnameQueries.Add(1)
					if kind == "dangling CNAME" {
						danglingCNAMEAnswer(t, w, req)
					} else {
						writeWildcardTestResponse(t, w, req, dns.RcodeNameError, nil, wildcardTestSOA())
					}
					return
				}
				time.Sleep(6 * time.Second)
				if kind == "NXDOMAIN" || kind == "dangling CNAME" {
					writeWildcardTestResponse(t, w, req, dns.RcodeNameError, nil, wildcardTestSOA())
					return
				}
				var answers []dns.RR
				if kind == "A" && req.Question[0].Qtype == dns.TypeA {
					answers = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: req.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET}, A: net.ParseIP("192.0.2.10")}}
				}
				if kind == "AAAA" && req.Question[0].Qtype == dns.TypeAAAA {
					answers = []dns.RR{&dns.AAAA{Hdr: dns.RR_Header{Name: req.Question[0].Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET}, AAAA: net.ParseIP("2001:db8::10")}}
				}
				writeWildcardTestResponse(t, w, req, dns.RcodeSuccess, answers)
			})
			ctx, cancel := context.WithTimeout(withResolverHealth(context.Background()), 25*time.Second)
			defer cancel()
			addresses := []string{address}
			err := lookupWithFailover(ctx, "host.example.test", utils.GetResolvers(addresses, svc1log.FromContext(ctx)), addresses, 0)
			if kind == "NXDOMAIN" {
				if !isDNSNotFound(err) {
					t.Fatalf("late NXDOMAIN was treated as resolver failure: %v", err)
				}
			} else if err != nil {
				t.Fatalf("lost delayed %s response: %v", kind, err)
			}
			if (kind == "NXDOMAIN" || kind == "dangling CNAME") && cnameQueries.Load() == 0 {
				t.Fatal("delayed negative skipped CNAME discovery")
			}
			h := ctx.Value(resolverHealthKey{}).(*resolverHealth)
			h.mu.Lock()
			failures := h.failed[address].consecutive
			h.mu.Unlock()
			if failures != 0 {
				t.Fatalf("valid delayed response counted as %d failures", failures)
			}
		})
	}
}

func TestCustomAddressLookupAcceptsLargeUDPAnswersWithoutTCP(t *testing.T) {
	for _, questionType := range []uint16{dns.TypeA, dns.TypeAAAA} {
		t.Run(dns.TypeToString[questionType], func(t *testing.T) {
			var sentLarge atomic.Bool
			// Only UDP is listening. Missing EDNS forces truncation and an
			// unavailable TCP fallback, as on networks that filter TCP DNS.
			address := startWildcardTestDNSServer(t, func(w dns.ResponseWriter, req *dns.Msg) {
				resp := new(dns.Msg)
				resp.SetReply(req)
				resp.Compress = true
				if req.Question[0].Qtype == questionType {
					for i := 0; i < 40; i++ {
						header := dns.RR_Header{Name: req.Question[0].Name, Rrtype: questionType, Class: dns.ClassINET}
						if questionType == dns.TypeA {
							resp.Answer = append(resp.Answer, &dns.A{Hdr: header, A: net.IPv4(192, 0, 2, byte(i+1))})
						} else {
							ip := net.ParseIP("2001:db8::")
							ip[15] = byte(i + 1)
							resp.Answer = append(resp.Answer, &dns.AAAA{Hdr: header, AAAA: ip})
						}
					}
					packed, err := resp.Pack()
					if err != nil || len(packed) <= 512 || len(packed) > 1232 {
						t.Errorf("invalid large-response fixture: bytes=%d err=%v", len(packed), err)
						return
					}
					sentLarge.Store(true)
				}
				size := 512
				if opt := req.IsEdns0(); opt != nil {
					size = int(opt.UDPSize())
				}
				resp.Truncate(size)
				if err := w.WriteMsg(resp); err != nil {
					t.Error(err)
				}
			})
			parent, cancel := context.WithTimeout(context.Background(), resolverExchangeTimeout)
			defer cancel()
			ctx, closePool := utils.WithDNSConnectionPool(withResolverHealth(parent))
			defer closePool()
			addresses := []string{address}
			if err := lookupWithFailover(ctx, "host.example.test", utils.GetResolvers(addresses, svc1log.FromContext(ctx)), addresses, 0); err != nil {
				t.Fatalf("large UDP address response required unavailable TCP: %v", err)
			}
			if !sentLarge.Load() {
				t.Fatal("did not exercise an answer larger than 512 bytes")
			}
		})
	}
}
