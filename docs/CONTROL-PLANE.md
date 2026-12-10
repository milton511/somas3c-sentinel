# Sentinel Control Plane — Milestone 2

## Operating model

1. Create an engagement. It starts in `draft`.
2. Register the signed authorization document. The CLI records its SHA-256 hash and basename; it does not copy the document.
3. An operator explicitly approves the authorization.
4. Add exact domains, individual IP addresses, or bounded CIDR ranges.
5. Specify permitted TCP ports for every asset.
6. Explicitly approve each scope asset.
7. Revoke authorization or scope when permission ends or changes.
8. Verify the global audit chain.

## Authorization requirements

- Authorization records require a document reference, SHA-256 digest, signer, start time and expiry.
- Approval is refused after expiry.
- Scope registration and approval require a currently approved, in-date authorization.
- Paused and closed engagements cannot receive new authorization or scope.
- The database stores the document basename and digest, not a copy of the document.

## Scope requirements

- Domains are exact ASCII hostnames. Wildcards and URL values are rejected.
- IP addresses are canonicalized.
- IPv4 CIDRs broader than /16 and IPv6 CIDRs broader than /48 are rejected.
- At least one explicit TCP port is required per asset.
- Scope assets remain pending until separately approved.
- Private IP ranges can be recorded for explicitly authorized internal labs; their presence is not permission to access them.

## Audit integrity

Every control-plane state change appends an event in the same transaction.
Each event hash covers the event data and the preceding event hash.
SQLite triggers reject ordinary updates and deletes to audit rows.
`sentinel-admin audit verify` checks sequence links and event digests.

This is tamper-evident, not tamper-proof. A database administrator who can rewrite the database and recompute the entire chain can defeat an unanchored hash chain. External signatures or protected off-host checkpoints are a later hardening milestone.

## Identity limitation

The CLI's `--actor` value is an audit label supplied by the operator. It does not authenticate that person or prove that the person is the named approver. Do not expose this CLI as a remote service. Strong operator authentication and approval separation are future work.

## Execution limitation

This milestone does not execute network requests, run scanners, or authorize a worker. Runtime egress enforcement and request-time scope verification must be implemented before assessment tools are connected.
