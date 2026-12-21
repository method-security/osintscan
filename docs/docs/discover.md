# Discover

The `osintscan discover` command performs passive reconnaissance and information gathering to collect open source intelligence about targets.

## Usage

```bash
osintscan discover [command]
```

## Available Commands

- **asn**: ASN information discovery using BGPView API
- **cdn**: CDN provider detection for IP addresses and domains
- **dns**: Comprehensive DNS intelligence gathering
- **idp**: Identity provider discovery for a domain
- **ip**: IP address and network intelligence
- **shodan**: Query the Shodan search engine

## Commands

### ASN

Retrieve detailed ASN information using BGPView's API.

#### Usage
```bash
osintscan discover asn --asn AS23028
```

#### Help Text
```bash
Discover information about ASN, including ASN description, CIDRs, country, and other metadata

Usage:
  osintscan discover asn [flags]

Flags:
      --asn string      The ASN number to lookup (e.g., AS23028 or 23028)
  -h, --help           help for asn
      --timeout int    The timeout in seconds for the ASN lookup (default 120)

Global Flags:
  -o, --output string        Output format (signal, json, yaml). Default value is signal (default "signal")
  -f, --output-file string   Path to output file. If blank, will output to STDOUT
  -q, --quiet                Suppress output
  -v, --verbose              Verbose output
```

### CDN

Check if IP addresses or domains belong to known CDN providers.

#### Usage
```bash
osintscan discover cdn --domain example.com
```

#### Help Text
```bash
Check if an IP address belongs to a known CDN provider

Usage:
  osintscan discover cdn [flags]

Flags:
      --domain string                The domain name to check against CDN provider ranges
      --dns-resolvers strings        Custom DNS resolvers (e.g. 10.0.0.1:53).
      --fingerprints-file string     The path to the CDN fingerprints file
  -h, --help                        help for cdn
      --ip-addresses strings        IP addresses or CIDRs to check (e.g. 1.2.3.4 or 1.2.3.0/24)

Global Flags:
  -o, --output string        Output format (signal, json, yaml). Default value is signal (default "signal")
  -f, --output-file string   Path to output file. If blank, will output to STDOUT
  -q, --quiet                Suppress output
  -v, --verbose              Verbose output
```

### IDP

Detect identity providers associated with a domain by querying public endpoints, DNS records, and federation metadata. Supports detection of Azure AD/Entra ID and Okta.

#### Usage
```bash
osintscan discover idp --domain example.com
```

#### Azure AD / Entra ID Detection

For domains using Azure AD/Entra ID, the command queries Microsoft's public federation and OpenID endpoints to extract:

- **Tenant details**: Tenant ID, brand name, cloud instance, namespace type
- **Federation status**: `MANAGED` (password auth via Azure AD), `FEDERATED` (auth delegated to on-prem IdP), or `UNKNOWN`
- **Federation metadata**: Auth URL, authorization endpoint, token endpoint, OpenID configuration URL
- **Credential type info**: Desktop SSO (Seamless SSO) status, preferred credential type (`PASSWORD`, `FEDERATION`, `FIDO2`, `WINDOWS_HELLO`, `PHONE_SIGN_IN`), custom branding configured
- **M365 service presence**: Detects Exchange Online, SharePoint Online, Teams, and Skype for Business (SSFB)

#### Okta Detection

For domains using Okta, the command tries four detection methods in order:

| Method | Description |
|--------|-------------|
| `DNS_CNAME` | Checks for a DNS CNAME on the domain pointing to an Okta endpoint |
| `OPENID_CONFIG` | Fetches the OpenID Connect discovery document from the domain |
| `AZURE_USERREALM_FEDERATION` | Queries Microsoft's UserRealm API to detect Okta federation |
| `ORG_SLUG_LOOKUP` | Generates candidate org slugs from the domain (e.g., `method.security` → `method-security`, `methodsecurity`, `method`) and probes `{slug}.okta.com` OIDC endpoints |

When detected, returns: org URL, issuer, custom domain, authorization endpoint, token endpoint, and the detection method used.

#### Help Text
```bash
Detect identity providers (Azure AD/Entra ID, Okta, etc.) associated with a domain by querying public endpoints, DNS records, and federation metadata.

Usage:
  osintscan discover idp [flags]

Flags:
      --domain string   The domain name to discover identity providers for
  -h, --help            help for idp
      --timeout int     The timeout in seconds for each HTTP request (default 30)

Global Flags:
  -o, --output string        Output format (signal, json, yaml). Default value is signal (default "signal")
  -f, --output-file string   Path to output file. If blank, will output to STDOUT
  -q, --quiet                Suppress output
  -v, --verbose              Verbose output
```

### DNS

Comprehensive DNS intelligence gathering capabilities.

#### Usage
```bash
osintscan discover dns [command]
```

#### DNS resolver failover

Forward, reverse, record, active-subdomain, ccTLD, and CDN lookups share a
command-scoped resolver health policy. Failed lookups retry another configured
resolver; three consecutive failures remove a server for the rest of the command.
Valid negative answers do not trigger failover or count as failures. A new command
starts with fresh resolver health. Parent cancellation does not penalize servers.

Go's resolver handles address, PTR, CNAME, NS, MX, TXT, and SRV lookups with a
five-second per-resolver budget (or a shorter configured limit). Active-subdomain
CNAME/wildcard probes retain their separate UDP/TCP budgets. The records command
retains its record parser and UDP/TCP selection, retries each record type
independently, and keeps successful records when another type fails. Its configured
overall query deadline still bounds retries; ccTLD's request timeout applies to
each resolver attempt.

Without custom resolvers, Go-based commands retain system DNS selection, including
OS-managed failover; individual system nameservers are not removed by this policy.
The records command retains its existing default resolver list. IDP, takeover,
and ASN DNS lookups also use the shared wrapper with system defaults. Certificate
and passive discovery API requests do not perform these direct DNS lookups.

#### Available Subcommands

- **certs**: Retrieve SSL/TLS certificates for domains
- **cctld**: Discover alternate country-code apex domains
- **records**: Fetch DNS records (A, AAAA, MX, TXT, etc.)
- **forward**: Perform forward DNS lookups
- **reverse**: Perform reverse DNS lookups on IPs/CIDRs
- **subdomain**: Subdomain discovery (active and passive)

#### Certs

Fetch and display SSL/TLS certificates associated with the specified domain.

##### Usage
```bash
osintscan discover dns certs --domain example.com
```

##### Help Text
```bash
Fetch and display SSL/TLS certificates associated with the specified domain, including certificate chains and metadata.

Usage:
  osintscan discover dns certs [flags]

Flags:
      --domain string   The domain name to retrieve SSL/TLS certificates for
  -h, --help            help for certs

Global Flags:
  -o, --output string        Output format (signal, json, yaml). Default value is signal (default "signal")
  -f, --output-file string   Path to output file. If blank, will output to STDOUT
  -q, --quiet                Suppress output
  -v, --verbose              Verbose output
```

#### Records

Query and display all DNS records for the specified domain.

##### Usage
```bash
osintscan discover dns records --domain example.com
```

##### Help Text
```bash
Query and display all DNS records (A, AAAA, MX, TXT, etc.) for the specified domain.

Usage:
  osintscan discover dns records [flags]

Flags:
      --dns-resolvers strings   DNS resolvers to use for record lookups (e.g. 10.0.0.1:53).
      --domain string           The domain name to query for DNS records
  -h, --help                    help for records
      --record-types strings    Comma-separated list of DNS record types to query (A, AAAA, CNAME, MX, NS, SOA, TXT, PTR, SRV, ALL) (default [ALL])

Global Flags:
  -o, --output string        Output format (signal, json, yaml). Default value is signal (default "signal")
  -f, --output-file string   Path to output file. If blank, will output to STDOUT
  -q, --quiet                Suppress output
  -v, --verbose              Verbose output
```

#### Forward

Perform forward DNS lookups to identify IPs associated with a domain.

##### Usage
```bash
osintscan discover dns forward --domain example.com
```

##### Help Text
```bash
Perform forward DNS lookups for the specified domain to identify associated IPs

Usage:
  osintscan discover dns forward [flags]

Flags:
      --dns-resolvers strings   Custom DNS resolvers (e.g. 10.0.0.1).
      --domain string              Domain name to perform forward lookups on
  -h, --help                      help for forward

Global Flags:
  -o, --output string        Output format (signal, json, yaml). Default value is signal (default "signal")
  -f, --output-file string   Path to output file. If blank, will output to STDOUT
  -q, --quiet                Suppress output
  -v, --verbose              Verbose output
```

#### Reverse

Perform reverse DNS lookups on IP addresses or CIDR ranges.

##### Usage
```bash
osintscan discover dns reverse --ip-addresses 8.8.8.8,1.1.1.1
osintscan discover dns reverse --cidr 192.168.1.0/24
```

##### Help Text
```bash
Perform a reverse DNS lookup on a single IP, list of IPs, or a CIDR range.

Usage:
  osintscan discover dns reverse [flags]

Flags:
      --cidr string             The CIDR range to perform reverse DNS lookup on
      --dns-resolvers strings   Custom DNS resolver/servers to use for queries (e.g. 1.1.1.1:53)
  -h, --help                    help for reverse
      --ip-addresses strings    The IP addresses to perform reverse DNS lookup on
      --threads int             Number of concurrent threads for scanning

Global Flags:
  -o, --output string        Output format (signal, json, yaml). Default value is signal (default "signal")
  -f, --output-file string   Path to output file. If blank, will output to STDOUT
  -q, --quiet                Suppress output
  -v, --verbose              Verbose output
```

#### ccTLD

Generate country-code TLD variants of a domain and resolve their A, AAAA, NS, and MX records.

##### Usage
```bash
osintscan discover dns cctld --domain example.com --cctlds-preset TOP50
osintscan discover dns cctld --domain example.com --cctlds ru,cn,de
```

##### Help Text
```bash
Usage:
  osintscan discover dns cctld [flags]

Flags:
      --cctlds strings          Explicit list of ccTLD labels to test (e.g. ru,cn,de)
      --cctlds-preset string    Named preset of ccTLDs: APT_RELEVANT, TOP50, EU27, ASEAN, ALL
      --dns-resolvers strings   Custom DNS resolvers (e.g. 1.1.1.1,8.8.8.8)
      --domain string           The domain name to pivot ccTLDs from (e.g. acme.com)
  -h, --help                    help for cctld
      --threads int             Number of concurrent DNS probe goroutines (default 50)
      --timeout int             Per-request timeout in milliseconds for DNS probes (default 5000)
```

#### Subdomain

Discover subdomains using various techniques.

##### Usage
```bash
osintscan discover dns subdomain [command]
```

##### Active

Actively discover subdomains using brute-force techniques with wordlists.

When multiple custom DNS resolvers are configured, transport errors, timeouts,
and server failures retry the same candidate against another available resolver.
Address lookups use Go's resolver with a five-second outer budget, excluding time
waiting for local connection capacity. Go retains control of address queries,
response handling, and its underlying per-query timeouts. Subsequent CNAME lookups
and each wildcard record query get
a separate twenty-second budget: up to ten seconds for UDP, with up to ten more
seconds for TCP fallback if UDP is unanswered or truncated. Resolvers with three
consecutive failures are removed for the rest of the scan, including wildcard
checks and recursive depths. Successful responses reset the failure count before
removal; late responses do not restore a removed resolver. A new scan starts with
the full resolver list. Valid negative answers are not treated
as resolver failures, and dangling CNAME discovery is preserved. If no resolver
can finish a candidate lookup, the report includes an incomplete-discovery error
and retains any subdomains already found. Successfully resolved branches still
receive deeper discovery when other branches are incomplete.

###### Usage
```bash
osintscan discover dns subdomain active --domain example.com --wordlist-size small
```

###### Help Text
```bash
Actively discover subdomains for the specified domain by bruteforcing common subdomain names and patterns.

Usage:
  osintscan discover dns subdomain active [flags]

Flags:
      --dns-resolvers strings   Custom DNS resolver/servers to use for queries (e.g. 1.1.1.1:53)
      --domain string           The domain name to discover subdomains for
  -h, --help                    help for active
      --max-depth int           Maximum recursion depth for subdomain discovery (default 1)
      --sleep int               Sleep time in milliseconds between requests to avoid rate limiting
      --subdomains strings      A list of subdomain names to test during discovery
      --threads int             Number of parallel threads to use for discovery (default 100)
      --timeout int             Maximum time (in minutes) to spend on subdomain discovery (default 65)
      --wildcard-checks int     Number of random subdomain probes used to detect wildcard DNS records (default 5)
      --wordlist-file string    The file containing the wordlist to use for discovery
      --wordlist-size string    The size of the in-built wordlist to use for discovery (default "SMALL")

Global Flags:
  -o, --output string        Output format (signal, json, yaml). Default value is signal (default "signal")
  -f, --output-file string   Path to output file. If blank, will output to STDOUT
  -q, --quiet                Suppress output
  -v, --verbose              Verbose output
```

##### Passive

Passively discover subdomains using external data sources without direct target interaction.

###### Usage
```bash
osintscan discover dns subdomain passive --domain example.com
```

###### Help Text
```bash
Identify subdomains for the specified domain using only passive data sources (no direct interaction with the target).

Usage:
  osintscan discover dns subdomain passive [flags]

Flags:
      --all-sources               Use all passive sources (subfinder equivalent of --all) (default true)
      --dns-resolvers strings     Custom DNS resolver/servers to use for queries (e.g. 1.1.1.1:53)
      --domain string             The domain name to passively enumerate subdomains for
  -h, --help                      help for passive
      --max-dns-queries int       Maximum number of DNS queries to perform per request (default 2000)
      --max-resolvers-qps int     Maximum number of queries per second per resolver (default 20)
      --modules strings           Which passive modules to run: SUBFINDER, AMASS, or ALL (default [SUBFINDER])
      --recursive-depth int       Recursive discovery depth (0=none, 1=re-scan discovered domains, 2=two levels deep, etc.) (default 1)
      --requests-per-second int   Maximum number of requests per second to send to the DNS resolvers
      --threads int               Number of concurrent threads for scanning (default 50)

Global Flags:
  -o, --output string        Output format (signal, json, yaml). Default value is signal (default "signal")
  -f, --output-file string   Path to output file. If blank, will output to STDOUT
  -q, --quiet                Suppress output
  -v, --verbose              Verbose output
```

### IP

IP address and CIDR range intelligence.

#### Domain ASN Lookup

Perform reverse DNS and ASN lookups on IP addresses or CIDR ranges.

##### Usage
```bash
osintscan discover ip domain-asn --ip-addresses 8.8.8.8,1.1.1.1
osintscan discover ip domain-asn --cidr 192.168.1.0/24
```

##### Help Text
```bash
Perform a reverse DNS lookup and ASN lookup on a single IP, list of IPs, or a CIDR range. Warning: /16 and larger can take upwards of 30 minutes.

Usage:
  osintscan discover ip domain-asn [flags]

Flags:
      --cidr string             The CIDR range to perform reverse DNS and ASN lookup on
      --dns-resolvers strings   Custom DNS resolver/servers to use for queries (e.g. 1.1.1.1:53)
  -h, --help                    help for domain-asn
      --ip-addresses strings    The IP addresses to perform reverse DNS and ASN lookup on

Global Flags:
  -o, --output string        Output format (signal, json, yaml). Default value is signal (default "signal")
  -f, --output-file string   Path to output file. If blank, will output to STDOUT
  -q, --quiet                Suppress output
  -v, --verbose              Verbose output
```

### Shodan

Leverage the [Shodan](https://www.shodan.io/) search engine to provide open source intelligence on exposed internet assets.

#### Authentication

All `osintscan discover shodan` commands leverage the Shodan API, which needs an API key in order to authenticate. All commands read from a `SHODAN_API_KEY` environment variable or from a `--api-key` flag where you can include your Shodan API key.

#### Usage
```bash
osintscan discover shodan [command]
```

#### Hostname

##### Usage
```bash
osintscan discover shodan hostname --query nginx --hostname example.com
```

##### Help Text
```bash
Query Shodan for information about a specific hostname, filtering results to match the provided hostname suffix.

Usage:
  osintscan discover shodan hostname [flags]

Flags:
      --api-key string    Shodan API Key
  -h, --help              help for hostname
      --hostname string   The hostname suffix to match in Shodan search results
      --query string      The search query string to use with Shodan (e.g., 'apache', 'nginx')

Global Flags:
  -o, --output string        Output format (signal, json, yaml). Default value is signal (default "signal")
  -f, --output-file string   Path to output file. If blank, will output to STDOUT
  -q, --quiet                Suppress output
  -v, --verbose              Verbose output
```
