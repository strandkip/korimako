# korimako

A remote [MCP](https://modelcontextprotocol.io) server that makes DNS
queries for agents that cannot send DNS packets themselves. It runs on
Cloudflare Workers.

Agents in cloud sandboxes often have no port 53 and an outbound proxy
that refuses DNS-over-HTTPS, so they end up asking a person to run
`dig` for them. An MCP connector is reached from outside the sandbox,
so korimako can ask on their behalf and hand back the whole answer.

The korimako, or bellbird, is a New Zealand bird. One calls and others
answer.

## What it does

It offers one tool, `dns_query`, which works like `dig`:

| Argument   | Default      | Meaning |
|------------|--------------|---------|
| `name`     | (required)   | The name to query. IDNs become A-labels; `\.` and `\DDD` escapes work. |
| `type`     | `A`          | A mnemonic (`MX`, `DS`, `HTTPS`, ...) or `TYPEnnn`. |
| `class`    | `IN`         | `IN`, `CH`, `HS` or `CLASSnnn`. |
| `resolver` | `cloudflare` | `cloudflare`, `google` or `quad9`, asked over DoH. |
| `server`   |              | A server to ask directly, by address or name, or a DoH URL. |
| `transport`| `tcp`        | With `server`: `tcp`, `tls` (DoT) or `https` (DoH). |
| `port`     | `53` or `853`| With `server` over `tcp` or `tls`: the default, or from 1024 to 65535. |
| `dnssec`   | `false`      | Set DO, to get RRSIGs and the rest. |
| `cd`       | `false`      | Set CD (checking disabled). |
| `rd`       | `true`       | Set RD (recursion desired). |
| `edns`     | `true`       | Send an OPT record, with a UDP size of 1232. |
| `nsid`     | `false`      | Ask for the server's NSID. |
| `format`   | `dig`        | `dig` for dig-style text, `json` for structured JSON. |

Queries always set AD, as dig does, so that a validating resolver
reports whether it validated the answer.

The answer comes back in full: the header flags (`aa tc rd ra ad cd`),
the RCODE including extended RCODEs such as BADVERS, the OPT record with
its options (NSID, Extended DNS Errors, cookies, client subnet), and all
three sections with their TTLs. RDATA is shown in presentation format
for some fifty types. The rest use the RFC 3597 generic form. In JSON,
the common types also come with their values as separate fields: TXT
strings kept apart, DNSKEY key tags and flag meanings, RRSIG times as
ISO 8601 dates, and SVCB and HTTPS parameters taken apart.

Without `server`, the query goes as an RFC 8484 DoH POST in wire format
to a public validating resolver, so AD in the answer is meaningful.
With `server`, it goes straight to that server: over TCP (RFC 7766) by
default, because a Worker cannot send UDP; over TLS (RFC 7858) with
`transport: tls`, where the certificate must match the name or address
given; or over DoH with `transport: https`, where `server` is an https
URL on port 443, or a host that gets `/dns-query`. Nothing over UDP or
QUIC is possible from a Worker, so there is no DoQ or DoH over HTTP/3. A
Worker also cannot open TCP to Cloudflare's own addresses, so neither
`server: 1.1.1.1` nor any Cloudflare-hosted name server
(`*.ns.cloudflare.com`) can be asked directly; use a resolver instead.

Zone transfers are not supported.

## Using it

Add `https://korimako.<your-subdomain>.workers.dev/mcp` as a custom
connector in your MCP client. In claude.ai that is under Settings,
Connectors, Add custom connector. There is no authentication.

Each client address may make 120 requests a minute. Connectors in
claude.ai reach korimako from Anthropic's addresses, so everyone using
it from there shares one allowance.

## Privacy and retention

korimako keeps nothing. It does not log queries or answers, and Workers
Logs are turned off in `wrangler.jsonc`. Cloudflare keeps its usual
request metrics for the account, which korimako cannot change. The
resolver or server asked sees the query and the address of the
Cloudflare data centre it came from.

## Building and testing

`make test` runs the tests with Node.js 22.6 or later and needs no
packages, so it runs on OpenBSD as well as Linux. The tests include a
mutation fuzzer for the decoder (`make fuzz` runs a million rounds),
and RDATA fixtures built and rendered by dnspython, an independent
implementation.

The rest needs `npm ci` first, which installs wrangler and TypeScript:

    make check     # tests, type check, and a dry-run bundle
    make dev       # run it locally at http://localhost:8787/mcp

wrangler's runtime has no OpenBSD build, so `make dev` and `make build`
need Linux or macOS.

[docs/setup.md](docs/setup.md) describes how to deploy it, from creating
the Cloudflare account to the GitHub Actions secrets. Every push to
`main` that passes the tests is deployed.

## Licence

ISC; see [LICENSE](LICENSE). The code was written mostly with an AI
model (Claude, by Anthropic), and it is not settled whether copyright
applies to such code. Where it does, these are the terms.

This repository follows the
[Strandkip conventions](https://github.com/strandkip/conventions),
except where [docs/decisions](docs/decisions/) says otherwise.
