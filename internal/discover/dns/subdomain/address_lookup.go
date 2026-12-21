package subdomain

import (
	"context"
	"fmt"
	"net"

	"github.com/miekg/dns"
)

// Custom DNS servers must use our attempt deadline, not net.Resolver's
// independent per-query timeout from the host's resolver configuration.
// Discovery only needs to know whether either address family has an answer.
func lookupCustomAddresses(ctx context.Context, host, server string) error {
	if net.ParseIP(host) != nil {
		return nil
	}
	results := make(chan error, 2)
	for _, questionType := range []uint16{dns.TypeA, dns.TypeAAAA} {
		go func() {
			results <- lookupCustomAddressRecord(ctx, host, server, questionType)
		}()
	}
	// Drain both queries before releasing lookup capacity or starting CNAME
	// discovery. One valid address family suffices even if the other fails.
	found := false
	var failure error
	for i := 0; i < 2; i++ {
		err := <-results
		if err == nil {
			found = true
		} else if !isDNSNotFound(err) {
			failure = err
		}
	}
	if found {
		return nil
	}
	if failure != nil {
		return failure
	}
	return &net.DNSError{Err: "no address records", Name: host, Server: server, IsNotFound: true}
}

func lookupCustomAddressRecord(ctx context.Context, host, server string, questionType uint16) error {
	msg := new(dns.Msg)
	msg.SetQuestion(dns.Fqdn(host), questionType)
	msg.RecursionDesired = true
	// Match Go's resolver advertisement. The DNS client uses this value for
	// its receive buffer too, preserving large UDP answers without TCP.
	msg.SetEdns0(1232, false)
	resp, err := exchangeDNSWithFallbackContext(ctx, msg, server)
	if err != nil {
		return err
	}
	if resp == nil || resp.Truncated {
		return fmt.Errorf("DNS %s query to %s returned no complete response", dns.TypeToString[questionType], server)
	}
	switch resp.Rcode {
	case dns.RcodeSuccess:
		for _, answer := range resp.Answer {
			if answer.Header().Rrtype == questionType {
				return nil
			}
		}
	case dns.RcodeNameError:
		// Both NXDOMAIN and NOERROR without addresses proceed to the existing
		// separate CNAME check, preserving dangling-CNAME discoveries.
	default:
		return fmt.Errorf("DNS %s query to %s returned %s", dns.TypeToString[questionType], server, dns.RcodeToString[resp.Rcode])
	}
	return &net.DNSError{Err: "no address records", Name: host, Server: server, IsNotFound: true}
}
