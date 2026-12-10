# Contributing to Sentinel

## Ground rules
- Every adapter MUST call `Store.LoadApprovedScopesForEngagement` before executing.
- Every adapter MUST call `Store.AppendToolAudit` after executing.
- No LLM output may bypass the scope check.
- All tests must pass (`go build ./... && go test ./... -count=1`).

## Adding a tool adapter
Copy `internal/adapters/nmap.go` as the template. Then:
1. Implement `Name()`, `ValidateArgs()`, `Run()`.
2. Reject dangerous args in `ValidateArgs` (output paths, script execution, `../`).
3. Call scope check before exec, audit after exec.
4. Add a test asserting `Name()` and one rejected arg.
5. Register in `internal/adapters/registry.go`.

## Adding a skill mapping
Skills live under `research/Anthropic-Cybersecurity-Skills/`. The loader (`internal/skills/loader.go`) parses `mitre_attack` frontmatter. To wire a skill to an adapter, add the technique IDs to the adapter's `ValidateArgs` allowlist.

## Reporting bugs
Open an issue with: the command you ran, the expected outcome, the actual outcome, and the output of `sqlite3 data/sentinel.db "SELECT * FROM audit_events ORDER BY created_at DESC LIMIT 5"`.

## Security disclosure
Do not open a public issue for security defects. Email the maintainer (see commit history).
