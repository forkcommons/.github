# `forkcommons-agent-check`

Stdlib-only Python CLI that verifies ForkCommons repositories and running services against the [ForkCommons Agent-Ready Standard](../../docs/AGENT-READY-STANDARD.md).

## Usage

### 1. Validate an `install-manifest.json`
```bash
python tools/forkcommons-agent-check/agent_check.py verify-manifest path/to/install-manifest.json
```

### 2. Verify a running service
```bash
python tools/forkcommons-agent-check/agent_check.py verify-live http://127.0.0.1:8080 --require-level 2
python tools/forkcommons-agent-check/agent_check.py verify-live http://127.0.0.1:8080 --require-level 3 --check-unauth-mcp-path /api/v1/agent/mcp
```

Flags:
- `--allow-disabled-mcp`: accept HTTP `403` (default-disabled MCP) during `--require-level 3` checks. Without this flag, Level 3 requires `401` so a disabled endpoint cannot mask a broken token check. (Mutually exclusive with `--require-mcp-401`.)
- `--require-mcp-401`: enforce HTTP `401` on unauthenticated MCP checks even below Level 3 (already the default for `--require-level 3`).
- `--allow-private`: allow non-loopback non-global IP targets (RFC1918, `100.64.0.0/10`, link-local, metadata) during `verify-live`. Loopback (`127.0.0.1` / `::1`) is allowed by default for local station checks.

Exit code `0` means `PASS`; exit code `1` means `FAIL` (with per-check sanitized JSON details).

## Run tests

```bash
python -m unittest discover -s tools/forkcommons-agent-check -p "test_*.py" -v
```
