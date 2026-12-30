# ForkCommons Agent-Ready Standard (v1.0)

**Privacy by default. Open to agents on public commons. Scoped and revocable by the operator for everything else.**

Fork Commons software is the opposite of closed commercial platforms that put CAPTCHAs, bot walls, and scraping blocks in front of public information. At the same time, towns, newsrooms, and public media stations have real legal, privacy, and editorial responsibilities.

This standard defines **four concrete, testable levels** (Levels 0–3) and **three default operator controls** so any AI coding harness or resident agent can install, inspect, and integrate ForkCommons software cleanly—without sacrificing local operator authority.

---

## Default Operator Controls (Every Self-Hosted App)

| Control | Ship Default | Why |
| :--- | :--- | :--- |
| **Public live-agent read access** (`ai-input`) | **ON** | Published records, articles, transcripts, schedules, and public video catalogs should be readable via clean JSON/Markdown/`llms.txt`/OpenAPI without CAPTCHAs or bot walls. Polite rate limits protect small-town hardware. |
| **AI model training crawlers** (`ai-train`) | **OFF** (`ai-train=no`) | Mirrors *"Privacy by default. Tracking by choice."* Operators can toggle training access ON with one click; defaults avoid irreversible bulk training ingestion without consent. |
| **Delegated operator agents** (Bearer tokens + MCP) | **OFF** until operator mints a token | Internal operations require explicit scoped, expirable, revocable Bearer tokens (`read` / `draft`) and an audit trail—never shared admin keys or browser cookie/CSRF hacks. |

### Hard Human-Only Gates
Operations that commit public authority, publish journalism, move money, or alter access policies must remain **architecturally uncallable by agent Bearer tokens** unless explicitly unlocked by an operator-authorized workflow:
- Municipal release windows (e.g., TownLight Records / Portal Publication)
- Newsroom story publication (e.g., TownReporter Publish Desk)
- Security/policy/token administration endpoints

---

## Readiness Levels (0–3)

### Level 0 — Open Front Door
- Serve `/robots.txt` allowing public pages and public API/discovery paths (`Allow: /api/...` if `/api/` is otherwise restricted), emitting `Content-Signal` matching the operator's policy.
- Serve `/llms.txt` in plain Markdown summarizing what the software or site does, what is public, and where its machine-readable specs live.
- Serve `/sitemap.xml` when publishing web pages.
- No CAPTCHAs, proof-of-work gates, or blanket AI-agent blocks on already-public information.

### Level 1 — Agent-Installable (Zero-Friction Setup)
- Publish a valid `install-manifest.json` at the repository root (conforming to [schemas/install-manifest.v1.schema.json](../schemas/install-manifest.v1.schema.json)).
- **`agent_readiness_level` MUST reflect what the downloadable `version` actually ships.** Level 1 installability can be declared for an existing downloadable release before Level 0/2/3 runtime endpoints are included in that release; when higher-level endpoints are implemented on `main` ahead of the next signed release, declare them in the optional `unreleased_main_level` field (must be `>= agent_readiness_level`).
- Include HTTPS download URLs, checksums (`SHA256SUMS`) / code-signing expectations, silent install commands, and non-interactive (`--non-interactive`, `--headless`, or config-file/env) bootstrap instructions so a harness can install without clicking GUI wizards.
- Expose a deterministic health endpoint (`/health` or `/healthz`) returning JSON (`200 OK`) and a machine-readable diagnostic CLI (`doctor --json`) where applicable.

### Level 2 — Agent-Readable Runtime (Structured Public Data)
- Expose unauthenticated, read-only public endpoints for already-published content (for example `/api/v1/public/...` or `/api/public/...`).
- Serve a public OpenAPI schema (such as `/api/public/openapi.json`) that contains **only public/health routes** and **never enumerates `/api/staff/*`, `/api/installer/*`, or private admin endpoints**.
- Support structured outputs (JSON, RSS/Atom, WebVTT, or Markdown) with citations and provenance intact, plus polite `Retry-After` / rate-limit headers instead of opaque `403` blocks.

### Level 3 — Agent-Operable Runtime (Operator-Controlled Agency)
- Provide an operator-managed **Agent Access** control surface (API + UI/CLI; an API-only backend on `main` ahead of its UI/CLI must disclose that pending status explicitly in docs and `llms.txt`):
  - Toggle public live-agent access, AI training policy, and delegated agent access.
  - Mint, list, and immediately revoke **scoped, expirable, rate-limited Bearer tokens** (stored hashed, checked in constant time, isolated from browser session+CSRF auth).
  - Record every **authenticated** agent API/MCP call in a bounded persisted audit log (`token_id`, `token_name`, `method`, `path_or_tool`, `outcome`, `status_code`), keeping high-volume liveness pings from evicting tool-read records, and track rejected/unauthenticated probes via bounded in-memory counters or rate-limited summaries (avoiding per-request disk-churn DoS).
- Expose an **MCP endpoint** (`stdio` for desktop tools, Streamable HTTP such as `/mcp` or `/api/v1/agent/mcp` for servers) backed by the exact same policy, scope, and rate-limit enforcement as HTTP endpoints.

---

## Deterministic Verification (`forkcommons-agent-check`)

Validate manifests and running instances with the stdlib-only verifier in [tools/forkcommons-agent-check/](../tools/forkcommons-agent-check/README.md):

```bash
python tools/forkcommons-agent-check/agent_check.py verify-manifest install-manifest.json
python tools/forkcommons-agent-check/agent_check.py verify-live http://127.0.0.1:8080 --require-level 2
python tools/forkcommons-agent-check/agent_check.py verify-live http://127.0.0.1:8080 --require-level 3 --public-openapi-path /api/v1/public/openapi.json --check-unauth-mcp-path /api/v1/agent/mcp
```

By default, Level 3 `verify-live` requires HTTP `401` on the unauthenticated MCP probe (proving the token lock is active). Pass `--allow-disabled-mcp` only when intentionally checking a server left in its default-disabled `403` posture. Non-loopback private/link-local/metadata IPs are blocked unless `--allow-private` is explicitly supplied.
