package mcp

import (
	"testing"

	"github.com/nlink-jp/mcptool"
)

// Org ADR-021 §4, now enforced by mcptool (ADR-0002): every tool refuses an
// argument it does not declare, naming it, before anything is resolved — no
// RDAP request, no port 43 connection.
func TestUnknownArgumentIsRefusedByName(t *testing.T) {
	cases := []struct {
		tool  string
		args  string
		field string
	}{
		{"lookup", `{"query":"example.com","refesh":true}`, "refesh"},
		{"lookup", `{"query":"example.com","kind":"domain"}`, "kind"},
		{"lookup", `{"query":"example.com","raw_text":true}`, "raw_text"},
		{"cache_status", `{"verbose":true}`, "verbose"},
		{"get_usage", `{"topic":"rdap"}`, "topic"},
		// The schema names are lower case; another case is another name.
		{"lookup", `{"Query":"example.com"}`, "Query"},
	}
	for _, tc := range cases {
		t.Run(tc.tool+"/"+tc.field, func(t *testing.T) {
			te := toolErr(t, open(t, testEngine(t)), tc.tool, tc.args)
			if te.Code != mcptool.CodeInvalidArguments || te.Details["argument"] != tc.field {
				t.Errorf("%s: %+v, want invalid_arguments naming %q", tc.tool, te, tc.field)
			}
		})
	}
}

// A wrong-typed argument is refused as malformed, naming it — not answered as
// if it were absent ("provide 'query'").
func TestMalformedArgumentsAreRefused(t *testing.T) {
	for _, c := range []struct{ args, argument string }{
		{`{"query":1}`, "query"},
		{`{"query":"example.com","raw":"yes"}`, "raw"},
		{`{"query":{"name":"example.com"}}`, "query"},
	} {
		te := toolErr(t, open(t, testEngine(t)), "lookup", c.args)
		if te.Code != mcptool.CodeInvalidArguments || te.Details["argument"] != c.argument {
			t.Errorf("%s: %+v, want invalid_arguments naming %q", c.args, te, c.argument)
		}
	}
}

// An omitted, empty or null arguments object still means none.
func TestOmittedArgumentsStillMeanNone(t *testing.T) {
	cl := open(t, testEngine(t))
	for _, args := range []string{``, `{}`, `null`} {
		if text, isErr := call(t, cl, "cache_status", args); isErr {
			t.Errorf("cache_status with arguments %q was refused: %s", args, text)
		}
	}
}
