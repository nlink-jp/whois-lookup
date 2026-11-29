package mcp

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"time"

	"github.com/nlink-jp/mcptool"

	"github.com/nlink-jp/whois-lookup/internal/bootstrap"
	"github.com/nlink-jp/whois-lookup/internal/engine"
	"github.com/nlink-jp/whois-lookup/internal/query"
	"github.com/nlink-jp/whois-lookup/internal/rdap"
)

// usageMarkdown is the operating manual returned by the get_usage tool. Its
// coherence with the real tools/results is pinned by usage_test.go.
//
//go:embed usage.md
var usageMarkdown string

// Instructions is the hint a client receives when it opens the server (the
// MCP `instructions` field, in initialize or server/discover) that makes
// get_usage discoverable and steers clients away from common errors.
const Instructions = "whois-lookup returns the registration data (registrar, dates, nameservers, abuse contact) " +
	"of a domain, IP address, or AS number — RDAP-first with a port 43 WHOIS fallback, no credentials. " +
	"Call the lookup tool with a single query; the input type is auto-detected and results are cached locally. " +
	"Tool errors are structured JSON ({code, message}); code \"not_found\" means the object does not exist. " +
	"Call get_usage for the full tool reference and error-recovery table."

// obj builds a tool's input schema. Every schema goes through here so that
// org ADR-021 §10's `additionalProperties: false` is set once instead of being
// remembered per tool — the next tool added gets the closed schema for free.
func obj(props map[string]any, required ...string) map[string]any {
	s := map[string]any{"type": "object", "properties": props, "additionalProperties": false}
	if len(required) > 0 {
		s["required"] = required
	}
	return s
}

// toolsList returns the advertised tool set with JSON Schema for each input.
func toolsList() []map[string]any {
	return []map[string]any{
		{
			"name":        "get_usage",
			"description": "Return this server's operating manual (markdown): the tools, the result schema, and the error-recovery table. Call it once before first use.",
			"inputSchema": obj(map[string]any{}),
		},
		{
			"name":        "lookup",
			"description": "Look up the registration data of a domain, IP address, or AS number (registrar, created/updated/expires, nameservers, status, abuse contact). RDAP-first with port 43 WHOIS fallback for RDAP-less ccTLDs such as .jp; IDN input is converted to punycode automatically. Results are cached locally (default 24h).",
			"inputSchema": obj(map[string]any{
				"query":   map[string]any{"type": "string", "description": "IP address, domain name (IDN ok), or AS number (e.g. AS13335)."},
				"type":    map[string]any{"type": "string", "enum": []string{"ip", "domain", "asn"}, "description": "Override input-type auto-detection."},
				"raw":     map[string]any{"type": "boolean", "description": "Include the raw RDAP response (raw) or WHOIS text (raw_text)."},
				"refresh": map[string]any{"type": "boolean", "description": "Bypass the local cache and re-fetch."},
			}, "query"),
		},
		{
			"name":        "cache_status",
			"description": "Report the local cache state: query-entry count, TTL, and the IANA bootstrap files' freshness.",
			"inputSchema": obj(map[string]any{}),
		},
	}
}

// register adds every tool of toolsList to ms, in order, each with its
// arguments decoded by mcptool before the handler runs (ADR-0002).
func (s *server) register(ms *mcptool.Server) error {
	handlers := map[string]func(t mcptool.Tool) error{
		"get_usage": func(t mcptool.Tool) error {
			return mcptool.AddNoArgs(ms, t, func(context.Context) (any, error) { return mcptool.Text(usageMarkdown), nil })
		},
		"lookup": func(t mcptool.Tool) error { return mcptool.Add(ms, t, s.toolLookup) },
		"cache_status": func(t mcptool.Tool) error {
			return mcptool.AddNoArgs(ms, t, func(context.Context) (any, error) { return s.toolCacheStatus(), nil })
		},
	}
	for _, def := range toolsList() {
		name, _ := def["name"].(string)
		desc, _ := def["description"].(string)
		schema, err := json.Marshal(def["inputSchema"])
		if err != nil {
			return fmt.Errorf("tool %s: %w", name, err)
		}
		add, ok := handlers[name]
		if !ok {
			return fmt.Errorf("tool %s has no handler", name)
		}
		if err := add(mcptool.Tool{Name: name, Description: desc, InputSchema: schema}); err != nil {
			return fmt.Errorf("tool %s: %w", name, err)
		}
	}
	return nil
}

// lookupArgs are lookup's arguments; their names are its schema's. query is
// required: mcptool refuses a call without it.
type lookupArgs struct {
	Query   string `json:"query"`
	Type    string `json:"type"`
	Raw     bool   `json:"raw"`
	Refresh bool   `json:"refresh"`
}

// argErr is an argument error the handler finds: invalid_arguments naming
// the argument (ADR-0002).
func argErr(name, msg string) error {
	return mcptool.NewError(mcptool.CodeInvalidArguments, msg).With("argument", name)
}

func (s *server) toolLookup(_ context.Context, a lookupArgs) (any, error) {
	if a.Query == "" {
		return nil, argErr("query", "provide 'query' (an IP address, domain name, or AS number)")
	}
	res, err := s.e.Lookup(a.Query, engine.Options{
		TypeHint: query.Type(a.Type),
		Raw:      a.Raw,
		Refresh:  a.Refresh,
	})
	switch {
	case errors.Is(err, query.ErrUnknownType):
		return nil, argErr("type", err.Error())
	case errors.Is(err, query.ErrInvalid):
		return nil, argErr("query", err.Error())
	case errors.Is(err, rdap.ErrNotFound):
		return nil, mcptool.NewError(CodeNotFound, err.Error())
	case errors.Is(err, engine.ErrNoRDAP):
		return nil, mcptool.NewError(CodeNoRDAPService, err.Error())
	case err != nil:
		return nil, mcptool.NewError(CodeNetworkError, err.Error())
	}
	return res, nil
}

func (s *server) toolCacheStatus() any {
	files := bootstrap.Status(filepath.Join(s.e.Cfg.CacheDir, "bootstrap"))
	bs := make([]map[string]any, 0, len(files))
	now := time.Now()
	for _, f := range files {
		bs = append(bs, map[string]any{
			"file":      f.Name,
			"fetched":   f.FetchedAt.UTC().Format(time.RFC3339),
			"age_hours": int(now.Sub(f.FetchedAt).Hours()),
		})
	}
	return map[string]any{
		"cache_dir":     s.e.Cfg.CacheDir,
		"query_entries": s.e.Cache.Count(),
		"ttl_hours":     int(s.e.Cfg.CacheTTL.Hours()),
		"bootstrap":     bs,
	}
}
