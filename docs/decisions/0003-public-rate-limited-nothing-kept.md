# 0003. Public, rate limited, and nothing kept

- **Status:** Accepted
- **Recorded:** 28 November 2026

## Decision

The service needs no authentication. Each client address may make 120
requests a minute, enforced by a Workers rate limiting binding. No
queries, answers or addresses are logged or kept: Workers Logs are off,
and nothing is written anywhere. There are no adverts and no payments.

Direct queries to a named server may only go to port 53 or to ports
from 1024 up, and zone transfers are refused. (Since
[0007](0007-zone-transfers.md), `dns_transfer` makes them, within its
own limits.)

## Reason

The maintainer agreed to a public service with per-address rate limits
on 28 November 2026. Authless remote servers are the simplest kind for
MCP clients to add. A per-address limit keeps one client from using the
service to hammer someone else's name servers. The port rule keeps it
from being used to poke at other services with DNS-shaped bytes. Keeping
nothing satisfies the conventions' retention rule (0005) in the simplest
way, and leaves nothing to leak. The account it runs on is a
non-commercial Cloudflare account, hence no adverts or payments.

## Batches

Added 23 December 2026: a JSON-RPC batch, which MCP's 2025-03-26 revision
allows, counted as one request however many queries it held, so one
address could send hundreds of times the limit. Each message in a batch
now counts as a request, and a batch holds at most 20. The first is
counted before the body is read, so a request that is then refused still
counts as one. The rest are charged through the binding's `delta`, which
the tests imitate from Cloudflare's documentation: a call is allowed
while the count is below the limit, even if `delta` takes it past.

## IPv6 clients

Added 29 December 2026: a client is an IPv4 address or an IPv6 /64, for
every limit, since one host can use any address in its /64
(`src/client.ts`, the same as whēkau's).

## The size of an answer

Added 29 December 2026: compression lets a DNS message of 64 KB stand
for tens of megabytes of text. A message whose names and type bit maps
come to more than 2.5 million octets when expanded is refused as one
that cannot be parsed. The fullest message of real data comes to 1.5
million: CNAMEs from one `ip6.arpa` name to another. `dns_query` gives at
most 250,000 characters of questions, options and records, and says how
many it left out; `format: wire` still gives the whole message.

## What is kept

Added 30 December 2026: "nothing" is nothing of a client's. The service
keeps counts for its limits, and IANA's published registries and trust
anchors, one copy of each, written over daily
([0008](0008-registries-fetched.md)).

## Open

- claude.ai connectors all come from Anthropic's addresses, so they
  share one allowance. If that turns out to bite, the limit can be
  raised, or keyed on something else.
