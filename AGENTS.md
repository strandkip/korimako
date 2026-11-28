# korimako: context for agents

Read the [Strandkip conventions](https://github.com/strandkip/conventions)
first. This file covers what is specific to korimako and wins where it
says so. The decisions that depart from the conventions are in
[docs/decisions](docs/decisions/).

## What it is for

A remote MCP server on Cloudflare Workers that makes DNS queries for
agents whose sandboxes cannot: no port 53, and an egress proxy that
refuses DoH. The maintainer works on DNS for a living, so the DNS has to
be exactly right. Get flags, RCODEs, EDNS, TTLs and presentation formats
right to the RFC, and follow BIND's dig where the RFCs leave room.

## Layout

- `src/wire.ts`: names, query encoding and message decoding.
- `src/rdata.ts`: RDATA presentation format and fields, per type.
- `src/constants.ts`: IANA mnemonics.
- `src/query.ts`: one query from tool arguments to a result, through a
  `Transport`, and the JSON rendering.
- `src/present.ts`: dig-style text.
- `src/mcp.ts`: the MCP JSON-RPC methods and the tool definition.
- `src/app.ts`: HTTP routing, the rate limiter, body limits.
- `src/net.ts`: the Workers transport, `fetch` for DoH and `connect`
  for TCP and TLS. It is the only file that imports
  `cloudflare:sockets`, so the tests never load it.
- `src/index.ts`: the Worker's entry point.

## Rules learnt so far

- Everything from the network is hostile. Every read in `Reader` checks
  bounds; compression pointers must point strictly backwards, which
  rules out loops; names stop at 255 octets. Malformed RDATA marks the
  record `malformed` and falls back to the RFC 3597 form rather than
  failing the message. The decoder throws only `DnsParseError`, and
  `test/fuzz.test.ts` holds it to that.
- DoH queries use ID 0 (RFC 8484 section 4.1). TCP and TLS queries use
  a random ID and the response is checked against it.
- DoH to a user-given URL is held to https on port 443 with no
  credentials, so the tool cannot be turned into a web proxy.
- A Worker cannot reach Cloudflare's own addresses over `connect()`,
  name servers of Cloudflare-hosted zones included, and cannot send
  UDP at all.
- The tests run under plain Node.js with type stripping, so TypeScript
  must stay within erasable syntax: no enums, no namespaces, no
  parameter properties. `erasableSyntaxOnly` in `tsconfig.json`
  enforces it. Imports name the `.ts` file.
- No runtime dependencies. Development dependencies are wrangler,
  TypeScript and type definitions, pinned exactly.
- New RDATA types get a fixture in `test/fixtures.json`. Those were made
  with dnspython 2.9.2 from zone file lines, which are kept in the `src`
  field. Where dig and dnspython differ, the test says which one we
  follow.

## Build and test

    make test      # Node.js 22.6 or later, nothing else
    npm ci && make check

CI (`.github/workflows/ci.yml`) runs `make check` on every pull request
and push, and deploys `main` with wrangler when the tests pass.
