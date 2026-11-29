# whois-lookup MCP server — operating manual

whois-lookup returns the **registration data** of a domain, IP address, or
AS number: registrar, creation/update/expiry dates, nameservers, status, and
abuse contact. Queries go to the official RDAP endpoints (resolved via the
IANA bootstrap registry) and fall back to raw port 43 WHOIS for ccTLDs
without RDAP (e.g. .jp). No credentials are needed; results are cached
locally (default TTL 24h), so repeated lookups are free and fast.

## Tools

### lookup

One query per call. The input type is auto-detected: an IP address
(v4/v6), an AS number (`AS13335` or bare digits), or a domain name.
IDN domains (e.g. `日本語.jp`) are converted to punycode in-house.

Arguments:

- `query` (string, required) — IP, domain, or AS number.
- `type` (string, optional) — `ip` | `domain` | `asn` to override detection
  (a bare number otherwise reads as an ASN).
- `raw` (boolean, optional) — include the raw registry payload: `raw`
  (RDAP JSON) or `raw_text` (WHOIS text).
- `refresh` (boolean, optional) — bypass the cache and re-fetch.

Result fields (empty fields are omitted): `query`, `query_ascii` (punycode
form when it differs), `type`, `source` (`rdap` | `whois`), `cached`,
`handle`, `name`, `registrar`, `created`, `updated`, `expires`,
`nameservers`, `status`, `range`, `country`, `abuse_contact` ({name,
email}), `raw`, `raw_text`.

Note: since GDPR, most registrant personal data is redacted by registries.
The reliably available fields are registrar, dates, nameservers, status,
and — for IP/ASN queries — the network name, range, country, and abuse
contact.

### cache_status

Reports the cache directory, query-entry count, TTL, and the IANA bootstrap
files' freshness. No arguments.

### get_usage

Returns this manual. No arguments.

## Arguments are strict

Every tool refuses an argument it does not declare, naming it, and an argument
of the wrong type: `{"code":"invalid_arguments","message":"unknown argument
\"refesh\"","details":{"argument":"refesh"}}`. Nothing runs before the arguments decode, so a rejected call reaches
neither a registry nor port 43 — fix the name or the type and call again. This
is the enforcing half of the closed schemas (org ADR-021 §4); a misspelt
`refresh` used to be dropped, which served a record from a 24-hour cache as a
freshly fetched one.

## Errors

Tool errors are structured JSON: `{"code": "...", "message": "...", "details": {...}}`;
an argument error names the argument in `details.argument`.

| code | meaning | recovery |
|------|---------|----------|
| `invalid_arguments` | An argument this tool does not declare (names match exactly, case included — usually a typo), one of the wrong JSON type (`query`/`type` are strings, `raw`/`refresh` booleans), a `query` that is empty or valid as none of IP / ASN / domain, or a `type` other than `ip`, `domain` and `asn`. `details.argument` names it. Nothing was sent to the network. | Fix that argument and call again. Pass `type` if auto-detection picked wrongly. |
| `missing_argument` | `lookup` without `query`; `details.argument` names it. | Give the IP, domain or AS number. |
| `not_found` | The registry answered authoritatively that the object does not exist (RDAP 404 / WHOIS no match). | Not an outage — the object is unregistered. |
| `no_rdap_service` | No RDAP endpoint exists for this IP/ASN registry. | Rare; usually indicates a bootstrap problem. Retry with `refresh: true`. |
| `internal_error` | A failure of the server's own (a result that could not be encoded). | Report it; calling again will not help. |
| `network_error` | A registry or IANA was unreachable, or answered abnormally. | Retry later; registries rate-limit aggressively, so avoid rapid retries — the cache exists for a reason. |
