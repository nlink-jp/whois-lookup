package mcp

// The codes of whois-lookup's tool errors beside mcptool's own
// invalid_arguments, missing_argument and internal_error (ADR-0002).
// usage.md's recovery table lists every one; usage_test.go pins that.
const (
	CodeNotFound      = "not_found"       // the registry holds no such object
	CodeNoRDAPService = "no_rdap_service" // no RDAP service and no WHOIS fallback for it
	CodeNetworkError  = "network_error"   // RDAP or WHOIS could not be reached or answered badly
)
