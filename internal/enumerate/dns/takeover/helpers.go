package takeover

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/Method-Security/osintscan/configs"
	dnsfern "github.com/Method-Security/osintscan/generated/go/enumerate/dns"
	"github.com/Method-Security/osintscan/internal/config"
	"github.com/Method-Security/osintscan/utils"
)

// RetrieveFingerprints retrieves the fingerprints defined in a JSON file from the given path.
// When fingerprintsPath is empty, loads from embedded configs directly.
// Otherwise reads from the filesystem path (user override).
func RetrieveFingerprints(fingerprintsPath string) ([]*dnsfern.DomainTakeoverFingerprint, error) {
	var fingerprints []*dnsfern.DomainTakeoverFingerprint

	var data []byte
	var err error
	if fingerprintsPath == "" {
		data, err = configs.ReadFile("pentest/dns/takeover/fingerprints.json")
	} else {
		var absPath string
		absPath, err = filepath.Abs(fingerprintsPath)
		if err != nil {
			return nil, err
		}
		data, err = os.ReadFile(absPath)
	}
	if err != nil {
		return nil, fmt.Errorf("could not read fingerprint file: %w", err)
	}

	err = json.Unmarshal(data, &fingerprints)
	if err != nil {
		return nil, fmt.Errorf("could not unmarshal fingerprint file: %w", err)
	}

	return fingerprints, nil
}

// createHTTPClient creates an HTTP client with the given TLS verification and timeout.
func createHTTPClient(ctx context.Context, verifyTLS bool, timeout int) (*http.Client, error) {
	return config.NewHTTPClientFromContext(ctx, verifyTLS, time.Duration(timeout)*time.Second)
}

// isVulnerable checks if the given body contains the fingerprint and matches CNAME/NXDOMAIN requirements.
func isVulnerable(cname string, body *string, returnsNXDomain bool, fp dnsfern.DomainTakeoverFingerprint) bool {
	if fp.Fingerprint != "" {
		// Return false if there is a CNAME defined in the fingerprint and the CNAME does not match
		cnameMatch := false
		if len(fp.Cname) > 0 {
			for _, fingerprintCname := range fp.Cname {
				// Check if pattern looks like regex (contains regex metacharacters)
				if strings.ContainsAny(fingerprintCname, "^$.*+?{}[]\\|()") {
					matched, err := regexp.MatchString(fingerprintCname, cname)
					if err == nil && matched {
						cnameMatch = true
					}
				} else {
					// Use simple string contains for backward compatibility
					if strings.Contains(cname, fingerprintCname) {
						cnameMatch = true
					}
				}
			}
		}

		if !cnameMatch {
			return false
		}

		// Check if the fingerprint is for NXDOMAIN
		if fp.NxDomain && returnsNXDomain {
			return true
		}

		// Check cnames and response body if it exists
		if body == nil {
			return false
		}

		// Convert the fingerprint and body to lowercase
		lowercaseFingerprint := strings.ToLower(fp.Fingerprint)
		lowercaseBody := strings.ToLower(*body)

		// Check if the fingerprint is in the body
		matched, err := regexp.MatchString(lowercaseFingerprint, lowercaseBody)
		if err != nil {
			return false
		}

		if matched {
			return true
		}
	}
	return false
}

// retrieveCNAMERecord returns the original domain, CNAME target (if any), and if the CNAME target returns NXDOMAIN.
func retrieveCNAMERecord(ctx context.Context, resolver utils.DNSResolver, rawURL string) (string, string, bool, error) {
	domain, err := getDomainFromURL(rawURL)
	if err != nil {
		return "", "", false, err
	}

	// Lookup the CNAME for the domain
	cnameTarget, err := resolver.LookupCNAME(ctx, utils.AbsoluteLookupName(domain))
	if err != nil {
		// This could be NXDOMAIN for the base domain itself
		if dnsErr, ok := err.(*net.DNSError); ok {
			if isNXDomainError(dnsErr.Err) {
				return domain, "", true, nil
			}
		}
		return domain, "", false, err
	}

	// Attempt to resolve the CNAME target (to see if it returns NXDOMAIN)
	_, err = resolver.LookupHost(ctx, utils.AbsoluteLookupName(cnameTarget))
	if err != nil {
		if dnsErr, ok := err.(*net.DNSError); ok {
			if isNXDomainError(dnsErr.Err) {
				return domain, cnameTarget, true, nil
			}
		}
		// fallback: don't treat it as NXDOMAIN, just propagate error
		return domain, cnameTarget, false, err
	}

	return domain, cnameTarget, false, nil
}

// isNXDomainError helps identify NXDOMAIN in DNS error message.
func isNXDomainError(errMsg string) bool {
	nxdomainIndicators := []string{"no such host", "nxdomain"}
	lower := strings.ToLower(errMsg)
	for _, indicator := range nxdomainIndicators {
		if strings.Contains(lower, indicator) {
			return true
		}
	}
	return false
}

// getDomainFromURL retrieves the domain from the given URL.
func getDomainFromURL(rawURL string) (string, error) {
	parsedURL, err := url.Parse(rawURL)
	if err != nil {
		return "", err
	}

	return parsedURL.Hostname(), nil
}
