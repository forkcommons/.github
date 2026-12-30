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
```

Exit code `0` means `PASS`; exit code `1` means `FAIL` (with per-check JSON details).

## Run tests

```bash
python -m unittest discover -s tools/forkcommons-agent-check -p "test_*.py" -v
```
