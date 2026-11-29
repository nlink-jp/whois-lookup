package mcp

import (
	"strings"
	"testing"
)

// TestUsagePinned keeps usage.md coherent with the real tool surface:
// adding/renaming a tool, a result field, or an error code means updating
// the manual, or this test fails.
func TestUsagePinned(t *testing.T) {
	for _, term := range []string{
		// tools
		"lookup", "cache_status", "get_usage",
		// lookup arguments
		"`query`", "`type`", "`raw`", "`refresh`",
		// result fields
		"query_ascii", "source", "registrar", "abuse_contact", "raw_text",
	} {
		if !strings.Contains(usageMarkdown, term) {
			t.Errorf("usage.md does not mention %q", term)
		}
	}
	// Every code a tool answers has a row in the recovery table.
	for _, code := range []string{"invalid_arguments", "missing_argument", "internal_error", CodeNotFound, CodeNoRDAPService, CodeNetworkError} {
		if !strings.Contains(usageMarkdown, "| `"+code+"`") {
			t.Errorf("usage.md's recovery table has no row for %q", code)
		}
	}
	for _, term := range []string{"lookup", "get_usage", "structured"} {
		if !strings.Contains(Instructions, term) {
			t.Errorf("Instructions does not mention %q", term)
		}
	}
}
