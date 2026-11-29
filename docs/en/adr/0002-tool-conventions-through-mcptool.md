# ADR-0002: The tool conventions come from nlink-jp/mcptool

| Field | Value |
|-------|-------|
| Status | **Accepted** (2026-11-29) |
| Date | 2026-11-29 |
| Binds | whois-lookup |
| Decision makers | nlink-jp maintainers |
| Triggered by | Organization ADR-031 (the MCP tool conventions live in one module, and the servers stop copying them). Issue nlink-jp/whois-lookup#2 |

## Context

ADR-0001 moved the protocol layer onto nlink-jp/mcp. The conventions above it stayed copied into this repository:
- the shell in `internal/mcp/server.go` (`toolResult`, `textResult`, the dispatch), with `errorResult` and `jsonResult`;
- `decodeArgs` and `argNames`;
- the serving hooks (`notifyContext`, `mcpStdin`, `mcpStdout`);
- the tests of the three probe clients and of a client over a pipe.

whois-lookup is in family B (lookups with structured errors); its reference is shodan-lookup (its ADR-0002).

## Decision

Follow mcptool's migration policy (`docs/en/migration.md`, up to v0.1.5). What applies here:

1. **Registering the tools (policy §2.1)**:
   - `lookup` is registered with `mcptool.Add` over a struct of its arguments.
   - `get_usage` and `cache_status` are registered with `AddNoArgs`. Their schemas carry an empty `properties: {}`, kept as they are.
   - The schema and the struct name the same set (registration checks it).
2. **Handlers and errors (policy §2.2)**: the argument errors move from today's `invalid_input` to mcptool's two codes (the operator's decision, 2026-11-28).

| Failure | Today's code | From now on | details |
|---|---|---|---|
| `query` left out or `null` | `invalid_input` | `missing_argument` (mcptool) | `argument: "query"` |
| `query` empty, or none of IP, AS number and domain | `invalid_input` | `invalid_arguments` | `argument: "query"` |
| `type` none of `ip`, `domain` and `asn` | `invalid_input` | `invalid_arguments` | `argument: "type"` |
| An unknown name or a wrong type | `invalid_input` | `invalid_arguments` (mcptool) | `argument: <name>` |
| No such registration | `not_found` | `not_found` (as today) | — |
| No RDAP service | `no_rdap_service` | `no_rdap_service` (as today) | — |
| The RDAP or WHOIS query failed | `network_error` | `network_error` (as today) | — |
| A result that cannot be encoded | `network_error` | `internal_error` (mcptool) | — |

   - The messages are today's, the engine's checks' included. A call without `query` is refused by mcptool, so its message becomes mcptool's `missing required argument "query"`.
   - To tell a `type` error from a `query` error, `query` gains `ErrUnknownType` (which wraps `ErrInvalid` too). The message is the same.
3. **Serving (policy §2.3)**: `cmdMCP` builds the server with `mcp.New(e, version)` and runs it with `serve.Run`. `notifyContext`, `mcpStdin` and `mcpStdout` go; the signal test uses the `serve.NotifyContext` hook, and the streams go in through `serve.Options`. mcptool's default options (`Workers` 1, `QueueDepth` 256, a logger of Warn and above to stderr) are today's values (ADR-0001's decision 2).
4. **Tests (policy §5)**:
   - The tool tests run on `tooltest`. The tests written as hand-made request lines stay, over a helper (`drive`) that turns each line into a call of a `tooltest` client.
   - One `tooltest.ProbeMatrix` and one `tooltest.SchemaContract` (no tool returns a path).
   - The test of arguments that are not an object goes (nlink-jp/mcp tests it).
   - Before and after are compared with `mcpsnap` (the before is v0.3.0; every call it sends is refused at decoding, so nothing reaches RDAP or port 43).
5. **Dependency**: add `github.com/nlink-jp/mcptool` v0.1.5 (the floor is v0.1.1; ADR-031 §3).
6. **Version**: a minor bump (v0.4.0).

## What a client sees change (from mcptool's detailed design §5.1)

- The value's JSON is one line (no more indentation). The values are the same.
- `<`, `>` and `&` arrive unescaped in result values: registrant and contact strings, `raw` and `raw_text` (the RDAP and WHOIS answers the other side wrote), and the echoed `query` carry them as they are, not as `\u003c`, `\u003e` or `\u0026`; so do error messages that echo the caller's text. The values are the same.
- The argument errors' codes are as in the table above, with the name in `details.argument`; an unknown name or a wrong type is worded `unknown argument "…"` / `argument "…" must be …`.
- With several problems in one call, the first one reported may change (unknown → missing → type).
- A result that cannot be encoded (none of today's results can fail to) is mcptool's `internal_error`, not `network_error` with `encode result: …`.
- The manual's (`usage.md`) recovery table is rewritten with the codes above.

These changes share one commit: each follows from swapping the shell for mcptool, and none can be had without the others.

## Defects found (closed by the migration)

- A result that could not be encoded was coded `network_error` (one of policy §4's "wrong code for a failure to write the result").
- A bad `type` came back as the same `invalid_input` as a bad `query`, so the caller could not tell which argument was at fault (2 above).

## Consequences

- `internal/mcp` keeps only the tools, their schemas and the list of codes.
- A defect in a convention is fixed once in mcptool and reaches this server by a floor raise.

## Alternatives considered

| Option | Why not |
|---|---|
| Keep the shell and call mcptool inside it | The copy stays, and ADR-031 §6's check (no `ToolServer` built outside mcptool) fails |
| Tell a `type` error apart by its wording | Wording changes; the error's type (`ErrUnknownType`) tells it apart |

## References

- Organization ADR-031, ADR-030, ADR-021 §4
- nlink-jp/mcptool v0.1.5: `docs/en/migration.md`, `docs/en/design.md` §5.1
- ADR-0001, shodan-lookup's ADR-0002
- Issue nlink-jp/whois-lookup#2
