# 0004. Tests on plain Node.js, so they run on OpenBSD

- **Status:** Proposed
- **Recorded:** 28 November 2026

## Decision

`make test` runs the tests with Node.js's own test runner and its type
stripping, with no packages installed. The Workers runtime is kept out
of the tests by a `Transport` interface: only `src/net.ts` uses
`cloudflare:sockets`, and the tests stand in for it.

## Reason

The conventions (0007) want the tests to run on Linux and on OpenBSD.
wrangler's runtime, workerd, has no OpenBSD build, so tests that ran
inside it, as Cloudflare's own test pool does, could not run there.
Node.js is in OpenBSD's ports. What the tests cannot cover is the thin
layer in `src/net.ts`, which `make dev` and the deployed Worker
exercise. Since there is no C here to run under ASan, the conventions'
fuzzing rule is met by a mutation fuzzer over real messages.
