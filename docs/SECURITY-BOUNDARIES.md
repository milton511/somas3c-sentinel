# Sentinel Security Boundaries

1. No target testing without a recorded, active authorization.
2. Scope must be checked at ingestion and immediately before every request.
3. AI output is untrusted input and cannot grant authorization.
4. Workers must not receive Docker socket access.
5. Worker egress must be mediated by an independently enforced policy layer.
6. State-changing tests require explicit approval.
7. Evidence and audit records must be attributable to an engagement.
8. Research repositories are untrusted reference material, not executable policy.

## Current implementation limitation

The initial policy package validates URL syntax, engagement authorization,
expiration, hostname scope, IP/CIDR scope and ports. It does not perform DNS
resolution, HTTP requests, redirect handling, or network egress enforcement.
It must not be treated as a complete request-time security boundary until
those controls are implemented and tested.
