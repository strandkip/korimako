# 0007. Zone transfers, with TSIG

- **Status:** Proposed
- **Recorded:** 28 December 2026

## Decision

korimako gets a fourth tool, `dns_transfer`. It asks one server for one
zone by AXFR (RFC 5936) over TCP, without authentication or with a TSIG
key (RFC 8945) given as a name, a secret and an algorithm. It says
whether the transfer completed, counts the records, and shows them as a
master file or JSON.

This replaces the part of decision 0003 that refused zone transfers.

## Reason

The maintainer asked for it on 28 December 2026. An agent that cannot
reach port 53 cannot transfer a zone either, whether to read one that is
open to all, to check that a server refuses strangers, or to check that a
key works.

## The secret

korimako had never been given a secret before. This one is used to make
the HMACs for one call, and is not kept, logged or repeated in any
message. korimako cannot help with where else it is: the conversation
with the agent, and the MCP client. So the tool's description and the
README say to use a key that allows transfers and nothing else, and tell
agents not to ask people for secrets.

The alternative was to keep keys in korimako's configuration and let
callers name them. The service is public and has no accounts, so anyone
could have used them.

## Checking the answer

- With a key, no record is shown or counted until a good signature
  covers it. Up to 99 messages in a row may be unsigned, as RFC 8945
  section 5.3.1 requires, but not the first or the last.
- The algorithms are those WebCrypto has: HMAC with SHA-1, which RFC 8945
  requires, SHA-256, SHA-384 and SHA-512. MD5 MUST NOT be used.
- Only what decodes as an answer to this AXFR query is shown, so the tool
  cannot be used to read servers that do not speak DNS. The port rule of
  decision 0003 applies.
- A refusal is an answer, not a failure of the tool.
- Records are shown as they arrive, duplicates included, and oddities
  such as records outside the zone are warnings. This is a tool for
  looking at a server, not a secondary.

## Limits

1. A transfer reads at most 16 MB, for at most 25 seconds, and waits at
   most 10 seconds for any one message. The root zone is under 2 MB.
2. A request holds one `dns_transfer`, `dns_audit` or `dns_query_many`.
3. A client address may make six transfers a minute.
4. The whole service makes at most 300 transfers an hour, counted by a
   second object of the audit counter's class.
5. A reply has at most 50,000 characters of records unless `max_chars`
   says otherwise, up to 5,000,000. An agent can seldom take more than
   the default; a program that calls korimako can.

Nothing is kept between calls, so `offset` transfers the zone again and
passes over what was shown before. The reply gives the serial, to compare.

## Left out

- IXFR. It answers a different question, what changed since a serial.
- Transfers over TLS (RFC 9103). It requires the ALPN token `dot`, and a
  Worker's `connect()` has no way to send one.
- Raw messages, as `dns_query` gives with `format: wire`, until something
  needs them.
