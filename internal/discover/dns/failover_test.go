package dns

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Method-Security/osintscan/utils"
	"github.com/miekg/dns"
)

func commandDNSServer(t *testing.T, transport string, handler dns.HandlerFunc) string {
	t.Helper()
	server := &dns.Server{Handler: handler}
	var address string
	if transport == "tcp" {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		server.Listener = listener
		address = listener.Addr().String()
	} else {
		packet, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		server.PacketConn = packet
		address = packet.LocalAddr().String()
	}
	go func() {
		if err := server.ActivateAndServe(); err != nil {
			t.Error(err)
		}
	}()
	t.Cleanup(func() { _ = server.Shutdown() })
	return address
}

func commandDNSAnswer(t *testing.T, w dns.ResponseWriter, req *dns.Msg, rcode int) {
	t.Helper()
	resp := new(dns.Msg)
	resp.SetReply(req)
	resp.Rcode = rcode
	resp.RecursionAvailable = true
	h := dns.RR_Header{Name: req.Question[0].Name, Rrtype: req.Question[0].Qtype, Class: dns.ClassINET, Ttl: 60}
	if rcode == dns.RcodeSuccess {
		switch h.Rrtype {
		case dns.TypeA:
			resp.Answer = []dns.RR{&dns.A{Hdr: h, A: net.ParseIP("192.0.2.10")}}
		case dns.TypePTR:
			resp.Answer = []dns.RR{&dns.PTR{Hdr: h, Ptr: "ptr.example.test."}}
		case dns.TypeTXT:
			resp.Answer = []dns.RR{&dns.TXT{Hdr: h, Txt: []string{"proof"}}}
		}
	}
	if err := w.WriteMsg(resp); err != nil {
		t.Error(err)
	}
}

func TestForwardAndReverseCommandsFailOver(t *testing.T) {
	bad := commandDNSServer(t, "udp", func(w dns.ResponseWriter, r *dns.Msg) { commandDNSAnswer(t, w, r, dns.RcodeServerFailure) })
	good := commandDNSServer(t, "udp", func(w dns.ResponseWriter, r *dns.Msg) { commandDNSAnswer(t, w, r, dns.RcodeSuccess) })
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	forward, errs := getLookups(ctx, "host.example.test", []string{bad, good})
	if len(errs) > 0 || len(forward) != 1 || *forward[0].IpAddress != "192.0.2.10" {
		t.Fatalf("forward lost result: %+v %v", forward, errs)
	}
	reverse, errs := performConcurrentReverseLookups(ctx, []string{"192.0.2.10"}, []string{bad, good}, 1)
	if len(errs) > 0 || len(reverse) != 1 || len(reverse[0].ReverseDnsNames) != 1 {
		t.Fatalf("reverse lost result: %+v %v", reverse, errs)
	}
}

func TestRecordCommandFailoverAndTransport(t *testing.T) {
	for _, transport := range []string{"udp", "tcp"} {
		t.Run(transport, func(t *testing.T) {
			var badCount atomic.Int64
			bad := commandDNSServer(t, transport, func(w dns.ResponseWriter, r *dns.Msg) {
				badCount.Add(1)
				commandDNSAnswer(t, w, r, dns.RcodeServerFailure)
			})
			good := commandDNSServer(t, transport, func(w dns.ResponseWriter, r *dns.Msg) { commandDNSAnswer(t, w, r, dns.RcodeSuccess) })
			ctx := utils.WithDNSResolverHealth(context.Background())
			servers := []string{transport + ":" + bad, transport + ":" + good}
			for i := 0; i < 3; i++ {
				records, err := getDNSRecords(ctx, "host.example.test", []uint16{dns.TypeA, dns.TypeTXT}, servers, 5)
				if err != nil || len(records) != 2 {
					t.Fatalf("records lost across failover: %+v %v", records, err)
				}
			}
			if utils.DNSResolverAvailable(ctx, servers[0]) {
				t.Fatal("record command did not remove bad server")
			}
			before := badCount.Load()
			if _, err := getDNSRecords(ctx, "other.example.test", []uint16{dns.TypeA}, servers, 5); err != nil {
				t.Fatal(err)
			}
			if badCount.Load() != before {
				t.Fatal("record command retried removed server")
			}
		})
	}
}

func TestRecordCommandPreservesNegativesAndPartialResults(t *testing.T) {
	var fallback atomic.Int64
	negative := commandDNSServer(t, "udp", func(w dns.ResponseWriter, r *dns.Msg) { commandDNSAnswer(t, w, r, dns.RcodeNameError) })
	other := commandDNSServer(t, "udp", func(w dns.ResponseWriter, r *dns.Msg) { fallback.Add(1); commandDNSAnswer(t, w, r, dns.RcodeSuccess) })
	ctx := utils.WithDNSResolverHealth(context.Background())
	records, err := getDNSRecords(ctx, "missing.example.test", []uint16{dns.TypeA}, []string{"udp:" + negative, "udp:" + other}, 5)
	if err != nil || len(records) != 0 || fallback.Load() != 0 {
		t.Fatalf("NXDOMAIN incorrectly failed over: %v %+v", err, records)
	}
	mixed := commandDNSServer(t, "udp", func(w dns.ResponseWriter, r *dns.Msg) {
		code := dns.RcodeSuccess
		if r.Question[0].Qtype == dns.TypeTXT {
			code = dns.RcodeServerFailure
		}
		commandDNSAnswer(t, w, r, code)
	})
	records, err = getDNSRecords(ctx, "host.example.test", []uint16{dns.TypeA, dns.TypeTXT}, []string{"udp:" + mixed}, 5)
	if err == nil || len(records) != 1 {
		t.Fatalf("lost partial results or hid failed TXT: %+v %v", records, err)
	}
}

func TestRecordCommandHonorsCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := getDNSRecords(ctx, "host.example.test", []uint16{dns.TypeA}, []string{"udp:127.0.0.1:1"}, 5); err == nil {
		t.Fatal("lost caller cancellation")
	}
}
