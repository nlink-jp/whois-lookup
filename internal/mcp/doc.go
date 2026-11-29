// Package mcp is whois-lookup's stdio MCP server, speaking both eras of the
// protocol through nlink-jp/mcp (ADR-0001), on nlink-jp/mcptool's tool
// conventions (ADR-0002), with the
// lookup / cache_status / get_usage tools. Tool errors are structured
// ({code, message, details}); invalid input returns code "invalid_arguments"
// without touching the network. The embedded usage.md manual is pinned by a
// test.
package mcp
