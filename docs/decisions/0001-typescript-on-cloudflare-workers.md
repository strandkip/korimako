# 0001. TypeScript on Cloudflare Workers

- **Status:** Proposed
- **Recorded:** 28 November 2026

## Decision

korimako is written in TypeScript and runs on Cloudflare Workers. It is
deployed with wrangler from GitHub Actions.

## Reason

The conventions call for C and POSIX sh, because most Strandkip tools
are meant to feel like part of OpenBSD. korimako is a hosted service
instead: it has to run somewhere that agents' MCP clients can reach,
without a machine to look after. The maintainer chose Workers. Workers
run JavaScript, or WebAssembly compiled from other languages, and
TypeScript is what the platform, wrangler and the examples use. Rust
through workers-rs would also work, but would add a toolchain and a
WebAssembly layer to something that is mostly byte handling and string
formatting.

The parts of the conventions that still apply are kept: the ISC licence
in every source file, the disclosure, `make test`, POSIX make, and no
GNU extensions in the Makefile.
