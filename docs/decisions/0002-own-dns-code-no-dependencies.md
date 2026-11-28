# 0002. Our own DNS message code, and no runtime dependencies

- **Status:** Proposed
- **Recorded:** 28 November 2026

## Decision

korimako builds and decodes DNS messages with its own code, and has no
runtime dependencies at all, not even an MCP SDK.

## Reason

The point of the tool is to show exactly what came back: every flag,
every option, every string in a TXT record. A library that hides any of
that, or renders it differently from dig, defeats the point, and the
JavaScript DNS libraries vary in how far they go. Owning the decoder
also means owning its hardening, which can then be fuzzed and reviewed
here. The MCP side is small: stateless Streamable HTTP is a JSON-RPC
POST with a JSON reply, and five methods. Writing it out costs less than
a dependency tree, and keeps the deployed Worker small. This is the same
reasoning as base libraries only in C.
