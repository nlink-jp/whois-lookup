package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/nlink-jp/mcptool"

	"github.com/nlink-jp/whois-lookup/internal/bootstrap"
	"github.com/nlink-jp/whois-lookup/internal/cache"
	"github.com/nlink-jp/whois-lookup/internal/config"
	"github.com/nlink-jp/whois-lookup/internal/engine"
	"github.com/nlink-jp/whois-lookup/internal/query"
	"github.com/nlink-jp/whois-lookup/internal/rdap"
)

type stubResolver struct{}

func (stubResolver) Resolve(q query.Query, _ time.Time) ([]string, error) {
	if q.Value == "none.example" {
		return nil, fmt.Errorf("%w for %q", bootstrap.ErrNoService, q.Value)
	}
	return []string{"https://rdap.test/"}, nil
}

type stubRDAP struct{}

func (stubRDAP) Lookup(base string, q query.Query) (*rdap.Result, json.RawMessage, error) {
	switch q.Value {
	case "gone.example":
		return nil, nil, fmt.Errorf("%w: gone", rdap.ErrNotFound)
	case "down.example":
		return nil, nil, errors.New("rdap: registry unreachable")
	}
	return &rdap.Result{Query: q.Original, Type: string(q.Type), Source: "rdap", Registrar: "Stub Registrar"},
		json.RawMessage(`{}`), nil
}

func testEngine(t *testing.T) *engine.Engine {
	t.Helper()
	return &engine.Engine{
		Cfg:       &config.Config{CacheTTL: time.Hour, CacheDir: t.TempDir()},
		Cache:     &cache.Store{Dir: t.TempDir()},
		Bootstrap: stubResolver{},
		RDAP:      stubRDAP{},
		Now:       time.Now,
	}
}

func TestServeProtocolAndTools(t *testing.T) {
	cl := open(t, testEngine(t))
	// initialize names the server and carries the instructions.
	if cl.Server().Name != "whois-lookup" || cl.Instructions() != Instructions {
		t.Errorf("server = %q, instructions = %q", cl.Server().Name, cl.Instructions())
	}
	// tools/list advertises the three tools, in toolsList's order.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	list, err := cl.ListTools(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, tl := range list.Tools {
		names = append(names, tl.Name)
	}
	if got := strings.Join(names, ","); got != "get_usage,lookup,cache_status" {
		t.Errorf("tools = %s", got)
	}

	// Successful lookup.
	if text, isErr := call(t, cl, "lookup", `{"query":"example.com"}`); isErr || !strings.Contains(text, "Stub Registrar") {
		t.Errorf("lookup = err:%v %s", isErr, text)
	}
	// Structured errors, with today's messages.
	if te := toolErr(t, cl, "lookup", `{"query":"!!!"}`); te.Code != mcptool.CodeInvalidArguments || te.Details["argument"] != "query" {
		t.Errorf("an invalid query: %+v", te)
	}
	// The engine's own errors, whole, under their codes.
	for q, code := range map[string]string{"gone.example": CodeNotFound, "down.example": CodeNetworkError, "none.example": CodeNoRDAPService} {
		_, engErr := testEngine(t).Lookup(q, engine.Options{})
		te := toolErr(t, cl, "lookup", `{"query":"`+q+`"}`)
		if te.Code != code || engErr == nil || te.Message != engErr.Error() {
			t.Errorf("%s: %+v, want %s with the engine's %v", q, te, code, engErr)
		}
	}
	// cache_status counts the cached lookup from above.
	if text, isErr := call(t, cl, "cache_status", ""); isErr || !strings.Contains(text, `"query_entries":1`) {
		t.Errorf("cache_status = err:%v %s", isErr, text)
	}
	// get_usage returns the manual.
	if text, isErr := call(t, cl, "get_usage", ""); isErr || text != usageMarkdown {
		t.Errorf("get_usage did not answer the manual (isErr=%v)", isErr)
	}
}

// The handler's argument checks name the argument they are about, with the
// engine's own message: a bad type hint is about type, not query, and an
// empty query is invalid_arguments, a missing one mcptool's missing_argument.
func TestArgumentErrorsNameTheirArgument(t *testing.T) {
	cl := open(t, testEngine(t))
	for _, c := range []struct{ args, code, argument, message string }{
		{`{"query":"example.com","type":"host"}`, mcptool.CodeInvalidArguments, "type", `invalid input: unknown type hint "host"`},
		{`{"query":"a b"}`, mcptool.CodeInvalidArguments, "query", "invalid input: control or whitespace character in input"},
		{`{"query":""}`, mcptool.CodeInvalidArguments, "query", "provide 'query' (an IP address, domain name, or AS number)"},
		{`{}`, mcptool.CodeMissingArgument, "query", `missing required argument "query"`},
	} {
		te := toolErr(t, cl, "lookup", c.args)
		if te.Code != c.code || te.Details["argument"] != c.argument || te.Message != c.message {
			t.Errorf("%s: %+v, want %s naming %s: %q", c.args, te, c.code, c.argument, c.message)
		}
	}
}
