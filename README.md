# Sentinel

## What is Sentinel

Sentinel is a security assessment engine that pairs an AI planner with a set of
policy-gated tool adapters. An operator records an engagement, a signed
authorization document, and an explicit scope (exact domains, IPs, or bounded
CIDRs with permitted TCP ports). The planner (an OpenAI-compatible chat model)
turns current findings into a list of intents; each intent is executed through a
registered adapter (nmap, httpx, ffuf, nuclei, http). Every tool invocation is
appended to a tamper-evident audit chain in SQLite.

Key properties:

- No target testing without a recorded, active authorization.
- Scope is checked at ingestion and immediately before every request.
- AI output is untrusted input and cannot grant authorization.
- State-changing tests require explicit approval.
- Evidence and audit records are attributable to an engagement.

See `docs/CONTROL-PLANE.md` and `docs/SECURITY-BOUNDARIES.md` for the full
operating model and current implementation limitations.

## Quick start with docker compose

1. Copy the environment file and adjust as needed:

   ```sh
   cp .env.example .env
   ```

2. Pull the planner model into the Ollama container:

   ```sh
   docker compose run --rm ollama ollama pull rafw007/qwen3.8-27b-redteam:latest
   ```

3. Start the stack:

   ```sh
   docker compose up -d
   ```

   This starts the `sentinel` service (built from `Dockerfile`) and the
   `ollama` service (`ollama/ollama:rocm`, bound to `127.0.0.1:11434`). The
   `sentinel` service mounts `./data` to `/data` and `./engagements` to
   `/engagements`, and reads its configuration from `.env`.

4. Create an engagement and run the planner loop:

   ```sh
   docker compose run --rm sentinel engagement create --name demo --actor operator
   docker compose run --rm sentinel engagement run \
     --engagement-id <ID> \
     --initial-findings /data/findings.json \
     --planner-endpoint "$OLLAMA_BASE_URL"
   ```

   `OLLAMA_BASE_URL` in `.env` points at the Ollama service inside the compose
   network (`http://ollama:11434/v1/chat/completions`).

## Running on Kali Linux

Kali already ships most of the tooling Sentinel's adapters shell out to.

1. Install Go (1.26 or newer) and build:

   ```sh
   sudo apt-get update
   sudo apt-get install -y golang git
   go build -o sentinel-admin ./cmd/sentinel-admin
   ```

2. Install the tools the adapters invoke:

   ```sh
   sudo apt-get install -y nmap httpx ffuf nuclei
   ```

3. Clone SecLists for the ffuf wordlist:

   ```sh
   sudo git clone --depth 1 https://github.com/danielmiessler/SecLists /usr/share/seclists
   ```

4. Configure the environment:

   ```sh
   export SENTINEL_DB=/path/to/sentinel.db
   export OLLAMA_BASE_URL=http://127.0.0.1:11434/v1/chat/completions
   ```

5. Run Ollama locally (or point `OLLAMA_BASE_URL` at a remote endpoint) and
   pull the model:

   ```sh
   ollama pull rafw007/qwen3.8-27b-redteam:latest
   ```

6. Use the CLI as in the Quick start, replacing `docker compose run --rm
   sentinel` with `./sentinel-admin`.

## Using OpenAI instead of Ollama

The planner speaks the OpenAI chat-completions API, so any compatible endpoint
works. To use OpenAI directly:

1. Set the API key in `.env`:

   ```sh
   OPENAI_API_KEY=sk-...
   ```

2. Point the planner at OpenAI's endpoint and pick an OpenAI model:

   ```sh
   export OLLAMA_BASE_URL=https://api.openai.com/v1/chat/completions
   export PLANNER_MODEL=gpt-4o-mini
   ```

3. Pass the endpoint to the run command:

   ```sh
   docker compose run --rm sentinel engagement run \
     --engagement-id <ID> \
     --initial-findings /data/findings.json \
     --planner-endpoint "$OLLAMA_BASE_URL"
   ```

   The `--planner-endpoint` flag (default
   `http://127.0.0.1:8080/v1/chat/completions`) selects the endpoint; the model
   name is configured in the planner. When using OpenAI, the request is signed
   with the configured signer, so set the API key in the environment the
   signer reads.

## Building from source

```sh
go build ./...
go build -o sentinel-admin ./cmd/sentinel-admin
```

The module requires Go 1.26. The Dockerfile builds the same binary in a
`golang:1.26` stage and copies it into a `debian:bookworm-slim` runtime image
that also installs `nmap`, `git`, `ca-certificates`, and clones SecLists into
`/usr/share/seclists`.

## Adapter list

The default registry (`internal/adapters/registry.go`) exposes these adapters:

| Adapter | Tool | Notes |
|---------|------|-------|
| `nmap`  | nmap   | TCP connect scan (`-sT -Pn`) on a fixed port set (80, 443, 8080, 8443). Rejects `--script`, `-oN`, and `../` arguments. |
| `httpx` | httpx  | Probes a single URL for status code, title, and tech detection. Scope-checked before execution. |
| `ffuf`  | ffuf   | Directory brute-force using the SecLists `raft-medium-directories.txt` wordlist. Scope-checked before execution. |
| `nuclei`| nuclei | Template scan at `low,medium,high,critical` severity, JSON output. Scope-checked before execution. |
| `sqlmap` | sqlmap | SQL injection probe (`--batch --smart --level 1 --risk 1`). Rejects `--os-shell`, `--os-pwn`, `--file-write`. Scope-checked before execution. |
| `dalfox` | dalfox | Reflected XSS scan (`--silence`). Rejects `--output`, `--blind`. Scope-checked before execution. |
| `http`  | (built-in) | Authenticated HTTP GET via a `Signer`. Scope-checked before execution. |

Every adapter appends a tool-invocation record (exit code, stdout SHA-256,
duration) to the audit chain after execution.

## Scope enforcement model

Scope is the boundary between "recorded" and "permitted":

- **Registration.** `sentinel-admin scope add` records an exact domain, a
  single IP, or a bounded CIDR (IPv4 no broader than /16, IPv6 no broader than
  /48) together with an explicit TCP port list. Wildcards and URL values are
  rejected.
- **Approval.** Scope assets stay `pending` until a separate
  `sentinel-admin scope approve` step. Registration and approval both require a
  currently approved, in-date authorization.
- **Request-time check.** Before any HTTP-based adapter (httpx, ffuf, nuclei,
  http) executes, the target is re-checked against the engagement's approved
  scopes: a literal IP must match an approved `ip`/`cidr` entry on the same
  port, and a hostname must match an approved `domain` entry on the same port
  (`internal/adapters/scope.go`). Out-of-scope targets are refused.
- **Revocation.** `sentinel-admin scope revoke` (and authorization revocation)
  closes the boundary; revoked assets no longer pass the request-time check.

This is a policy gate, not a network egress firewall. The current policy layer
validates URL syntax, authorization, expiry, hostname/IP/CIDR scope, and
ports; it does not perform DNS resolution, redirect handling, or network-level
egress enforcement. See `docs/SECURITY-BOUNDARIES.md` for the full list of
boundaries and the current implementation limitation.


## First successful run

After `docker compose up -d` and seeding an engagement with approved scope, the loop produces audit rows like these:

```
tool.audit|nmap|succeeded|2026-12-10 16:42:33
tool.audit|httpx|succeeded|2026-12-10 16:42:34
tool.audit|nuclei|succeeded|2026-12-10 16:42:34
```

Each row is one tool invocation under the engagement approved scope. `succeeded` means the tool ran and returned zero or more findings.
