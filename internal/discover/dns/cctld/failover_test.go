package cctld

import (
	"context"
	"net"
	"testing"
	"time"

	dnsfern "github.com/Method-Security/osintscan/generated/go/discover/dns"
	"github.com/Method-Security/osintscan/utils"
	"github.com/miekg/dns"
)

func pivotTestServer(t *testing.T, handler dns.HandlerFunc) string {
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

func TestCandidateRetainsAddressesNSAndMXAfterResolverTimeout(t *testing.T) {
	bad := pivotTestServer(t, func(dns.ResponseWriter, *dns.Msg) {})
	good := pivotTestServer(t, func(w dns.ResponseWriter, r *dns.Msg) {
		resp := new(dns.Msg)
		resp.SetReply(r)
		resp.RecursionAvailable = true
		h := dns.RR_Header{Name: r.Question[0].Name, Rrtype: r.Question[0].Qtype, Class: dns.ClassINET, Ttl: 60}
		if h.Name != "brand.net." {
			resp.Rcode = dns.RcodeNameError
		} else {
			switch h.Rrtype {
			case dns.TypeA:
				resp.Answer = []dns.RR{&dns.A{Hdr: h, A: net.ParseIP("192.0.2.10")}}
			case dns.TypeNS:
				resp.Answer = []dns.RR{&dns.NS{Hdr: h, Ns: "ns.brand.net."}}
			case dns.TypeMX:
				resp.Answer = []dns.RR{&dns.MX{Hdr: h, Mx: "mail.brand.net.", Preference: 10}}
			}
		}
		if err := w.WriteMsg(resp); err != nil {
			t.Error(err)
		}
	})
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	resolver := utils.NewFailoverResolver(ctx, []string{bad, good}, 50*time.Millisecond)
	result, err := processCandidateTLD(ctx, "brand", "net", "brand.com", dnsfern.DiscoverDnsCctldConfig{Timeout: 50}, resolver)
	if err != "" || result == nil || len(result.Ips) != 1 || len(result.Ns) != 1 || len(result.Mx) != 1 || result.Wildcard {
		t.Fatalf("lost records after timeout: %+v %s", result, err)
	}
}
