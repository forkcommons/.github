"""Deterministic CLI verifier for the ForkCommons Agent-Ready Standard (v1.0)."""

from __future__ import annotations

import argparse
import http.client
import ipaddress
import json
from pathlib import Path
import posixpath
import re
import socket
import sys
import time
from typing import Any
import urllib.error
import urllib.parse
import urllib.request

VALID_OS = frozenset({"windows", "linux", "macos", "container", "cross-platform"})
VALID_INSTALL_KINDS = frozenset({"exe", "msi", "deb", "pkg", "oci", "source", "script"})
VALID_TOKEN_AUTH = frozenset({"none", "env-bearer", "scoped-bearer", "oauth-bearer"})

TOP_ALLOWED_KEYS = frozenset(
    {
        "schema_version",
        "product",
        "summary",
        "version",
        "license",
        "homepage",
        "repository",
        "agent_readiness_level",
        "unreleased_main_level",
        "platforms",
        "health_endpoints",
        "doctor_command",
        "public_endpoints",
        "operator_controls",
        "human_only_gates",
    }
)
PLATFORM_ALLOWED_KEYS = frozenset(
    {
        "os",
        "arch",
        "install_kind",
        "download_url",
        "checksums_url",
        "signature_note",
        "silent_install",
        "headless_bootstrap",
    }
)
PUBLIC_ALLOWED_KEYS = frozenset(
    {"robots_txt", "llms_txt", "openapi_public", "api_base", "mcp_public", "mcp_agent"}
)
OPERATOR_ALLOWED_KEYS = frozenset(
    {
        "public_agents_default",
        "ai_training_default",
        "delegated_agents_default",
        "token_auth",
        "policy_endpoints",
        "audit_endpoint",
    }
)
DEFAULT_FORBIDDEN_PREFIXES = (
    "/api/staff",
    "/api/installer",
    "/operator",
    "/api/v1/agent/tokens",
    "/api/v1/agent/policy",
    "/api/v1/agent/audit",
    "/api/v1/auth",
    "/api/v1/scheduling",
    "/api/v1/publishing",
)
MAX_RESPONSE_BYTES = 2 * 1024 * 1024
MUTATING_HTTP_METHODS = frozenset({"post", "put", "patch", "delete", "trace"})
_CTRL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]")


def _sanitize_text(value: Any, max_len: int = 200) -> str:
    cleaned = _CTRL_CHARS_RE.sub(" ", str(value))
    if len(cleaned) > max_len:
        return cleaned[: max_len - 3] + "..."
    return cleaned


def _check(name: str, passed: bool, detail: str) -> dict[str, Any]:
    return {"name": name, "passed": bool(passed), "detail": detail}


def _is_https_url(value: Any) -> bool:
    if not isinstance(value, str) or any(c.isspace() for c in value):
        return False
    parsed = urllib.parse.urlsplit(value)
    return parsed.scheme == "https" and bool(parsed.netloc)


def _is_rel_path(value: Any) -> bool:
    return (
        isinstance(value, str)
        and value.startswith("/")
        and not value.startswith("//")
        and not any(c.isspace() for c in value)
    )


def _is_opt_str_or_null(value: Any, *, rel_path: bool = False) -> bool:
    if value is None:
        return True
    if not isinstance(value, str):
        return False
    return _is_rel_path(value) if rel_path else True


def validate_manifest_data(data: Any) -> dict[str, Any]:
    checks: list[dict[str, Any]] = []

    if not isinstance(data, dict):
        return {
            "verdict": "FAIL",
            "checks": [_check("manifest_object", False, "Manifest root must be a JSON object.")],
        }

    extra_top = sorted(k for k in data if k not in TOP_ALLOWED_KEYS)
    checks.append(
        _check(
            "no_unknown_top_fields",
            not extra_top,
            "No unknown top-level keys." if not extra_top else f"Unknown keys: {', '.join(extra_top)}",
        )
    )

    required_top = (
        "schema_version",
        "product",
        "version",
        "license",
        "repository",
        "agent_readiness_level",
        "platforms",
        "health_endpoints",
        "public_endpoints",
        "operator_controls",
    )
    missing = [k for k in required_top if k not in data]
    checks.append(
        _check(
            "required_top_fields",
            not missing,
            "All required top-level fields present." if not missing else f"Missing: {', '.join(missing)}",
        )
    )

    checks.append(
        _check(
            "schema_version",
            data.get("schema_version") == "1.0",
            f"schema_version={data.get('schema_version')!r}",
        )
    )

    for key in ("product", "version", "license"):
        val = data.get(key)
        checks.append(
            _check(
                f"non_empty_{key}",
                isinstance(val, str) and bool(val.strip()),
                f"{key}={val!r}",
            )
        )

    if "summary" in data:
        sval = data["summary"]
        checks.append(
            _check(
                "summary_string",
                isinstance(sval, str) and bool(sval.strip()),
                "summary valid" if isinstance(sval, str) and sval.strip() else "summary must be a non-empty string",
            )
        )

    repo = data.get("repository")
    checks.append(_check("repository_https", _is_https_url(repo), f"repository={repo!r}"))
    if "homepage" in data:
        checks.append(
            _check("homepage_https", _is_https_url(data["homepage"]), f"homepage={data['homepage']!r}")
        )

    if "doctor_command" in data:
        dc = data["doctor_command"]
        checks.append(
            _check(
                "doctor_command_type",
                dc is None or isinstance(dc, str),
                f"doctor_command={dc!r}",
            )
        )

    if "human_only_gates" in data:
        hog = data["human_only_gates"]
        hog_ok = isinstance(hog, list) and all(isinstance(item, str) and bool(item.strip()) for item in hog)
        checks.append(_check("human_only_gates", hog_ok, f"count={len(hog) if isinstance(hog, list) else 'invalid'}"))

    level = data.get("agent_readiness_level")
    level_ok = not isinstance(level, bool) and isinstance(level, int) and 0 <= level <= 3
    checks.append(_check("agent_readiness_level", level_ok, f"agent_readiness_level={level!r}"))

    unreleased_ok = True
    unreleased_val: int | None = None
    unreleased_detail = "unreleased_main_level not set"
    if "unreleased_main_level" in data:
        raw_u = data["unreleased_main_level"]
        if raw_u is None:
            unreleased_detail = "unreleased_main_level=None"
        elif not isinstance(raw_u, bool) and isinstance(raw_u, int) and 0 <= raw_u <= 3:
            if level_ok and raw_u < level:
                unreleased_ok = False
                unreleased_detail = (
                    f"unreleased_main_level ({raw_u}) must be >= agent_readiness_level ({level})"
                )
            else:
                unreleased_val = raw_u
                unreleased_detail = f"unreleased_main_level={raw_u}"
        else:
            unreleased_ok = False
            unreleased_detail = f"unreleased_main_level must be integer 0..3 or null, got {raw_u!r}"
        checks.append(_check("unreleased_main_level", unreleased_ok, unreleased_detail))

    effective_level = (
        max(level, unreleased_val if unreleased_val is not None else level) if level_ok else -1
    )

    platforms = data.get("platforms")
    plat_ok = isinstance(platforms, list) and len(platforms) >= 1
    plat_err = ""
    if plat_ok:
        for idx, plat in enumerate(platforms):
            if not isinstance(plat, dict):
                plat_ok = False
                plat_err = f"platforms[{idx}] must be an object."
                break
            extra_p = sorted(k for k in plat if k not in PLATFORM_ALLOWED_KEYS)
            if extra_p:
                plat_ok = False
                plat_err = f"platforms[{idx}] has unknown keys: {', '.join(extra_p)}"
                break
            os_val = plat.get("os")
            if not isinstance(os_val, str) or os_val not in VALID_OS:
                plat_ok = False
                plat_err = f"platforms[{idx}].os invalid: {os_val!r}"
                break
            if not isinstance(plat.get("arch"), str) or not plat["arch"].strip():
                plat_ok = False
                plat_err = f"platforms[{idx}].arch must be non-empty."
                break
            ik_val = plat.get("install_kind")
            if not isinstance(ik_val, str) or ik_val not in VALID_INSTALL_KINDS:
                plat_ok = False
                plat_err = f"platforms[{idx}].install_kind invalid: {ik_val!r}"
                break
            if not isinstance(plat.get("silent_install"), str) or not plat["silent_install"].strip():
                plat_ok = False
                plat_err = f"platforms[{idx}].silent_install must be non-empty."
                break
            for url_key in ("download_url", "checksums_url"):
                if url_key in plat and not _is_https_url(plat[url_key]):
                    plat_ok = False
                    plat_err = f"platforms[{idx}].{url_key} must be an https:// URL string"
                    break
            if not plat_ok:
                break
            for opt_key in ("signature_note", "headless_bootstrap"):
                if opt_key in plat and not isinstance(plat[opt_key], str):
                    plat_ok = False
                    plat_err = f"platforms[{idx}].{opt_key} must be a string"
                    break
            if not plat_ok:
                break
    else:
        plat_err = "platforms must be a non-empty list."
    checks.append(
        _check(
            "platforms",
            plat_ok,
            f"{len(platforms)} valid platform target(s)." if plat_ok else plat_err,
        )
    )

    health = data.get("health_endpoints")
    health_ok = (
        isinstance(health, list)
        and len(health) >= 1
        and all(_is_rel_path(ep) for ep in health)
    )
    checks.append(_check("health_endpoints", health_ok, f"health_endpoints={health!r}"))

    pub = data.get("public_endpoints")
    pub_reasons: list[str] = []
    pub_ok = isinstance(pub, dict)
    if not pub_ok:
        pub_reasons.append("public_endpoints must be a JSON object")
    else:
        extra_pub = sorted(k for k in pub if k not in PUBLIC_ALLOWED_KEYS)
        if extra_pub:
            pub_reasons.append(f"unknown keys: {', '.join(extra_pub)}")
        if not _is_rel_path(pub.get("robots_txt")):
            pub_reasons.append(f"invalid robots_txt: {pub.get('robots_txt')!r}")
        if not _is_rel_path(pub.get("llms_txt")):
            pub_reasons.append(f"invalid llms_txt: {pub.get('llms_txt')!r}")
        for opt_k in ("openapi_public", "api_base", "mcp_public", "mcp_agent"):
            if not _is_opt_str_or_null(pub.get(opt_k), rel_path=True):
                pub_reasons.append(f"invalid {opt_k}: {pub.get(opt_k)!r}")
        if not pub_reasons and effective_level >= 2 and not _is_rel_path(pub.get("openapi_public")):
            pub_reasons.append(
                f"effective level {effective_level} requires non-null relative path openapi_public"
            )
        if not pub_reasons and effective_level >= 3 and not (
            _is_rel_path(pub.get("mcp_public")) or _is_rel_path(pub.get("mcp_agent"))
        ):
            pub_reasons.append(
                f"effective level {effective_level} requires mcp_public or mcp_agent path"
            )
        pub_ok = not pub_reasons
    checks.append(
        _check(
            "public_endpoints",
            pub_ok,
            "public_endpoints valid" if pub_ok else "; ".join(pub_reasons),
        )
    )

    op = data.get("operator_controls")
    op_reasons: list[str] = []
    op_ok = isinstance(op, dict)
    if not op_ok:
        op_reasons.append("operator_controls must be a JSON object")
    else:
        extra_op = sorted(k for k in op if k not in OPERATOR_ALLOWED_KEYS)
        if extra_op:
            op_reasons.append(f"unknown keys: {', '.join(extra_op)}")
        for bool_k in ("public_agents_default", "ai_training_default", "delegated_agents_default"):
            if not isinstance(op.get(bool_k), bool):
                op_reasons.append(f"{bool_k} must be a boolean")
        token_auth = op.get("token_auth")
        if not isinstance(token_auth, str) or token_auth not in VALID_TOKEN_AUTH:
            op_reasons.append(f"invalid token_auth: {token_auth!r}")
        if "policy_endpoints" in op:
            pe = op.get("policy_endpoints")
            if not (isinstance(pe, list) and all(_is_rel_path(x) for x in pe)):
                op_reasons.append("policy_endpoints must be a list of relative paths")
        if not _is_opt_str_or_null(op.get("audit_endpoint"), rel_path=True):
            op_reasons.append(f"invalid audit_endpoint: {op.get('audit_endpoint')!r}")
        if not op_reasons and effective_level >= 3 and token_auth == "none":
            op_reasons.append(
                f"effective level {effective_level} requires token_auth != 'none'"
            )
        op_ok = not op_reasons
    checks.append(
        _check(
            "operator_controls",
            op_ok,
            "operator_controls valid" if op_ok else "; ".join(op_reasons),
        )
    )

    verdict = "PASS" if all(c["passed"] for c in checks) else "FAIL"
    return {"verdict": verdict, "checks": checks}


def verify_manifest_file(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {
            "verdict": "FAIL",
            "checks": [_check("file_exists", False, f"File not found: {path}")],
        }
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:
        return {
            "verdict": "FAIL",
            "checks": [_check("json_parse", False, f"Invalid JSON: {exc}")],
        }
    return validate_manifest_data(data)


class _SameOriginRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        orig = urllib.parse.urlsplit(req.full_url)
        dest = urllib.parse.urlsplit(urllib.parse.urljoin(req.full_url, newurl))
        if req.get_method().upper() not in {"GET", "HEAD"}:
            return None
        if (dest.scheme, dest.netloc) != (orig.scheme, orig.netloc):
            return None
        return super().redirect_request(req, fp, code, msg, headers, newurl)


_HTTP_OPENER = urllib.request.build_opener(_SameOriginRedirectHandler)


def _check_target_ip_allowed(url: str, *, allow_private: bool) -> str | None:
    """Block non-loopback private/link-local/metadata/multicast targets unless allow_private=True."""
    if allow_private:
        return None
    parsed = urllib.parse.urlsplit(url)
    host = parsed.hostname
    if not host:
        return f"Missing host in URL: {_sanitize_text(url)}"
    try:
        ip = ipaddress.ip_address(host)
        addrs = [ip]
    except ValueError:
        try:
            infos = socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme == "https" else 80))
            addrs = [ipaddress.ip_address(info[4][0]) for info in infos]
        except (OSError, ValueError):
            return None  # Let HTTP open emit the concrete DNS error.
    for addr in addrs:
        if addr.is_loopback:
            continue
        mapped = getattr(addr, "ipv4_mapped", None)
        if mapped is not None and mapped.is_loopback:
            continue
        check_addr = mapped if mapped is not None else addr
        if not check_addr.is_global:
            return (
                f"Blocked non-loopback non-global address {addr} "
                f"for host {_sanitize_text(host)} (pass --allow-private to override)."
            )
    return None


def _read_bounded_with_deadline(resp: Any, *, timeout: float, deadline: float) -> tuple[bytes | None, str | None]:
    chunks: list[bytes] = []
    total = 0
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return None, f"Request exceeded {timeout:.1f}s wall-clock deadline."
        # Update underlying socket timeout before each read so slow-drip responses cannot stall.
        sock = getattr(getattr(getattr(resp, "fp", None), "raw", None), "_sock", None)
        if sock is not None and hasattr(sock, "settimeout"):
            try:
                sock.settimeout(max(0.05, remaining))
            except OSError:
                pass
        reader = getattr(resp, "read1", resp.read)
        chunk = reader(min(65536, MAX_RESPONSE_BYTES + 1 - total))
        if not chunk:
            break
        chunks.append(chunk)
        total += len(chunk)
        if total > MAX_RESPONSE_BYTES:
            return None, f"Response exceeded {MAX_RESPONSE_BYTES} bytes limit."
    return b"".join(chunks), None


def _fetch(
    url: str,
    *,
    method: str = "GET",
    body: bytes | None = None,
    headers: dict[str, str] | None = None,
    timeout: float = 8.0,
    allow_private: bool = False,
) -> tuple[int, dict[str, str], str]:
    blocked_reason = _check_target_ip_allowed(url, allow_private=allow_private)
    if blocked_reason:
        return 0, {}, blocked_reason

    deadline = time.monotonic() + timeout
    req = urllib.request.Request(url, data=body, method=method, headers=headers or {})
    try:
        with _HTTP_OPENER.open(req, timeout=timeout) as resp:
            raw_bytes, err = _read_bounded_with_deadline(resp, timeout=timeout, deadline=deadline)
            if err is not None:
                return 0, {}, err
            raw = (raw_bytes or b"").decode("utf-8", errors="replace")
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
            return int(resp.status), hdrs, raw
    except urllib.error.HTTPError as exc:
        try:
            raw_bytes, err = _read_bounded_with_deadline(exc, timeout=timeout, deadline=deadline)
            raw = (raw_bytes or b"").decode("utf-8", errors="replace") if err is None else ""
            hdrs = {k.lower(): v for k, v in (exc.headers.items() if exc.headers else [])}
            return int(exc.code), hdrs, raw
        finally:
            exc.close()
    except (urllib.error.URLError, http.client.HTTPException, TimeoutError, OSError, ValueError) as exc:
        return 0, {}, _sanitize_text(exc)


def _looks_like_html(headers: dict[str, str], body: str) -> bool:
    ctype = headers.get("content-type", "").lower()
    if "text/html" in ctype or "application/xhtml+xml" in ctype:
        return True
    prefix = body.lstrip()[:64].lower()
    return prefix.startswith("<!doctype html") or prefix.startswith("<html")


def _parse_robots_groups(
    robots_text: str,
) -> dict[str, tuple[list[str], list[str], list[str]]]:
    groups: dict[str, tuple[list[str], list[str], list[str]]] = {}
    current_agents: list[str] = []
    in_user_agent_header = False

    clean_text = robots_text.lstrip("\ufeff")
    for raw_line in clean_text.splitlines():
        if not raw_line.strip():
            current_agents = []
            in_user_agent_header = False
            continue
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            # Comment-only lines inside a group do NOT terminate the group (RFC 9309).
            continue
        if ":" not in line:
            continue
        key, val = [part.strip() for part in line.split(":", 1)]
        key_l = key.lower()
        if key_l == "user-agent":
            if not in_user_agent_header:
                current_agents = []
            in_user_agent_header = True
            if val:
                agent_l = val.lower()
                if agent_l not in current_agents:
                    current_agents.append(agent_l)
                groups.setdefault(agent_l, ([], [], []))
        else:
            in_user_agent_header = False
            for agent_l in current_agents:
                allows_l, disallows_l, signals_l = groups[agent_l]
                if key_l == "disallow" and val:
                    disallows_l.append(val)
                elif key_l == "allow" and val:
                    allows_l.append(val)
                elif key_l == "content-signal" and val:
                    signals_l.append(val)
    return groups


def _effective_robots_rules(
    groups: dict[str, tuple[list[str], list[str], list[str]]],
    agent_name: str,
) -> tuple[list[str], list[str], list[str]]:
    agent_l = agent_name.lower()
    if agent_l in groups:
        return groups[agent_l]
    return groups.get("*", ([], [], []))


def _parse_robots_rules(robots_text: str, *, target_agents: tuple[str, ...] = ("*",)) -> tuple[list[str], list[str], list[str]]:
    groups = _parse_robots_groups(robots_text)
    if len(target_agents) == 1:
        return _effective_robots_rules(groups, target_agents[0])
    allows: list[str] = []
    disallows: list[str] = []
    signals: list[str] = []
    for agent in target_agents:
        a, d, s = _effective_robots_rules(groups, agent)
        allows.extend(a)
        disallows.extend(d)
        signals.extend(s)
    return allows, disallows, signals


def _glob_match(pattern: str, text: str, *, anchored_end: bool) -> bool:
    """Linear O(n*m) wildcard '*' matcher for RFC 9309 robots.txt rules (ReDoS-free)."""
    p_len = len(pattern)
    t_len = len(text)
    pi = 0
    ti = 0
    star_pi = -1
    star_ti = 0
    while ti < t_len:
        if pi < p_len and pattern[pi] == "*":
            star_pi = pi
            star_ti = ti
            pi += 1
        elif pi < p_len and pattern[pi] == text[ti]:
            pi += 1
            ti += 1
        elif not anchored_end and pi == p_len:
            return True
        elif star_pi != -1:
            pi = star_pi + 1
            star_ti += 1
            ti = star_ti
        else:
            return False
    while pi < p_len and pattern[pi] == "*":
        pi += 1
    return pi == p_len


def _robots_rule_matches(rule: str, path: str) -> bool:
    if not rule:
        return False
    anchored_end = rule.endswith("$")
    body = re.sub(r"\*+", "*", rule[:-1] if anchored_end else rule)
    return _glob_match(body, path, anchored_end=anchored_end)


def _is_path_allowed_by_robots(path: str, allows: list[str], disallows: list[str]) -> bool:
    best_allow = max((len(p) for p in allows if _robots_rule_matches(p, path)), default=-1)
    best_disallow = max((len(p) for p in disallows if _robots_rule_matches(p, path)), default=-1)
    if best_disallow < 0:
        return True
    return best_allow >= best_disallow


def _normalize_openapi_path(path: str) -> str:
    cur = path
    for _ in range(16):
        decoded = urllib.parse.unquote(cur)
        if decoded == cur:
            break
        cur = decoded
    cur = cur.replace("\\", "/")
    cur = cur.split("#", 1)[0].split("?", 1)[0]
    # Strip RFC 3986 matrix params per path segment so "/health;/api/staff/secret" keeps later segments.
    cur = "/".join(seg.split(";", 1)[0] for seg in cur.split("/"))
    stripped = "/" + cur.lstrip("/")
    return posixpath.normpath(stripped).lower()


def _find_dangling_component_refs(spec: dict[str, Any]) -> list[str]:
    components = spec.get("components")
    comp_map = components if isinstance(components, dict) else {}
    dangling: list[str] = []

    def walk(node: Any) -> None:
        if isinstance(node, dict):
            ref = node.get("$ref")
            if isinstance(ref, str):
                decoded_ref = ref
                for _ in range(16):
                    nxt = urllib.parse.unquote(decoded_ref)
                    if nxt == decoded_ref:
                        break
                    decoded_ref = nxt
                if not decoded_ref.startswith("#/components/"):
                    dangling.append(_sanitize_text(ref, 120))
                elif decoded_ref != ref:
                    dangling.append(_sanitize_text(ref, 120))
                else:
                    parts = ref.removeprefix("#/components/").split("/", 1)
                    if len(parts) != 2 or parts[0] == "securitySchemes":
                        dangling.append(_sanitize_text(ref, 120))
                    else:
                        section = parts[0]
                        name = parts[1].replace("~1", "/").replace("~0", "~")
                        sec_obj = comp_map.get(section)
                        if not isinstance(sec_obj, dict) or name not in sec_obj:
                            dangling.append(_sanitize_text(ref, 120))
            for val in node.values():
                walk(val)
        elif isinstance(node, list):
            for item in node:
                walk(item)

    walk(spec.get("paths"))
    if isinstance(spec.get("webhooks"), dict):
        walk(spec.get("webhooks"))
    walk(comp_map)
    return dangling


def verify_live_target(
    base_url: str,
    *,
    require_level: int = 2,
    health_path: str = "/health",
    public_openapi_path: str = "/api/public/openapi.json",
    forbidden_prefixes: tuple[str, ...] = DEFAULT_FORBIDDEN_PREFIXES,
    expect_public_prefix: str | None = None,
    check_unauth_mcp_path: str | None = None,
    require_mcp_401: bool = False,
    allow_disabled_mcp: bool = False,
    allow_private: bool = False,
) -> dict[str, Any]:
    base = base_url.rstrip("/")
    parsed_base = urllib.parse.urlsplit(base)
    if parsed_base.scheme not in {"http", "https"} or not parsed_base.netloc:
        return {
            "verdict": "FAIL",
            "base_url": _sanitize_text(base),
            "require_level": require_level,
            "checks": [
                _check(
                    "base_url_scheme",
                    False,
                    f"base_url must be http:// or https:// with a host: {_sanitize_text(base)!r}",
                )
            ],
        }
    checks: list[dict[str, Any]] = []
    norm_forbidden = tuple((p.rstrip("/") or "/").lower() for p in forbidden_prefixes)

    # 1. robots.txt
    r_code, r_hdrs, r_body = _fetch(base + "/robots.txt", allow_private=allow_private)
    groups = _parse_robots_groups(r_body)
    allows, disallows, signals = _effective_robots_rules(groups, "*")
    required_paths = ["/llms.txt"]
    if require_level >= 2 and public_openapi_path:
        required_paths.append(public_openapi_path)
    if expect_public_prefix:
        required_paths.append(expect_public_prefix)

    r_is_html = _looks_like_html(r_hdrs, r_body)
    robots_ok = r_code == 200 and not r_is_html
    robots_fail_reason = ""
    if r_code == 0:
        robots_fail_reason = f", err={_sanitize_text(r_body)}"
    elif robots_ok:
        for bot in ("*", "Claude-User", "ChatGPT-User", "OAI-SearchBot"):
            b_allows, b_disallows, _ = _effective_robots_rules(groups, bot)
            for req_path in required_paths:
                if not _is_path_allowed_by_robots(req_path, b_allows, b_disallows):
                    robots_ok = False
                    robots_fail_reason = f", blocked_bot={bot}, blocked_path={_sanitize_text(req_path)}"
                    break
            if not robots_ok:
                break
    safe_signals = [_sanitize_text(s, 80) for s in signals[:8]]
    safe_allows = [_sanitize_text(a, 80) for a in allows[:16]]
    safe_disallows = [_sanitize_text(d, 80) for d in disallows[:16]]
    checks.append(
        _check(
            "robots_txt",
            robots_ok,
            f"status={r_code}, html={r_is_html}, signals={safe_signals}, allows={safe_allows}, disallows={safe_disallows}{robots_fail_reason}",
        )
    )

    # 2. llms.txt
    l_code, l_hdrs, l_body = _fetch(base + "/llms.txt", allow_private=allow_private)
    l_is_html = _looks_like_html(l_hdrs, l_body)
    llms_ok = l_code == 200 and bool(l_body.strip()) and not l_is_html
    l_err = f", err={_sanitize_text(l_body)}" if l_code == 0 else ""
    checks.append(
        _check(
            "llms_txt",
            llms_ok,
            f"status={l_code}, html={l_is_html}, bytes={len(l_body)}{l_err}",
        )
    )

    # 3. health endpoint (Level >= 1)
    if require_level >= 1:
        h_code, _, h_body = _fetch(base + health_path, allow_private=allow_private)
        h_json_ok = False
        if h_code == 200:
            try:
                parsed_h = json.loads(h_body)
                h_json_ok = isinstance(parsed_h, dict)
            except Exception:
                h_json_ok = False
        h_err = f", err={_sanitize_text(h_body)}" if h_code == 0 else ""
        checks.append(
            _check(
                "health_endpoint",
                h_json_ok,
                f"GET {health_path} -> status={h_code}, json_dict={h_json_ok}{h_err}",
            )
        )

    # 4. public OpenAPI (Level >= 2)
    if require_level >= 2:
        o_code, _, o_body = _fetch(base + public_openapi_path, allow_private=allow_private)
        o_ok = False
        detail = (
            f"GET {public_openapi_path} -> status={o_code}, err={_sanitize_text(o_body)}"
            if o_code == 0
            else f"GET {public_openapi_path} -> status={o_code}"
        )
        if o_code == 200:
            try:
                spec = json.loads(o_body)
                if not isinstance(spec, dict):
                    detail = "status=200, invalid_openapi=root JSON must be an object"
                elif "openapi" not in spec:
                    detail = "status=200, invalid_openapi=missing 'openapi' key"
                elif not isinstance(spec.get("paths"), dict):
                    detail = "status=200, invalid_openapi=missing or non-object 'paths' key"
                else:
                    paths = spec["paths"]
                    leaked: list[str] = []
                    mutating: list[str] = []
                    for p, item in paths.items():
                        norm_p = _normalize_openapi_path(str(p))
                        if any(
                            pref == "/"
                            or norm_p == pref
                            or norm_p.startswith(pref + "/")
                            or (pref + "/") in (norm_p + "/")
                            for pref in norm_forbidden
                        ):
                            leaked.append(_sanitize_text(p, 120))
                        if isinstance(item, dict):
                            bad_m = [m for m in item if m.lower() in MUTATING_HTTP_METHODS]
                            if bad_m:
                                mutating.append(f"{_sanitize_text(p, 100)}:{','.join(bad_m)}")
                    webhooks = spec.get("webhooks")
                    if isinstance(webhooks, dict) and webhooks:
                        for wk, witem in webhooks.items():
                            leaked.append(f"webhook:{_sanitize_text(wk, 80)}")
                            if isinstance(witem, dict):
                                bad_m = [m for m in witem if m.lower() in MUTATING_HTTP_METHODS]
                                if bad_m:
                                    mutating.append(f"webhook:{_sanitize_text(wk, 80)}:{','.join(bad_m)}")
                    comp_obj = spec.get("components")
                    path_items = comp_obj.get("pathItems") if isinstance(comp_obj, dict) else None
                    if isinstance(path_items, dict) and path_items:
                        for pk, pitem in path_items.items():
                            if isinstance(pitem, dict):
                                bad_m = [m for m in pitem if m.lower() in MUTATING_HTTP_METHODS]
                                if bad_m:
                                    mutating.append(f"pathItem:{_sanitize_text(pk, 80)}:{','.join(bad_m)}")
                    sec_schemes = comp_obj.get("securitySchemes") if isinstance(comp_obj, dict) else None
                    has_sec_schemes = bool(sec_schemes)
                    dangling_refs = _find_dangling_component_refs(spec)
                    expected_clean = expect_public_prefix.rstrip("/").lower() if expect_public_prefix else ""
                    has_expected = (
                        True
                        if not expect_public_prefix
                        else any(
                            (_np := _normalize_openapi_path(str(p))) == (expected_clean or "/")
                            or (not expected_clean and _np.startswith("/"))
                            or (expected_clean and _np.startswith(expected_clean + "/"))
                            for p in paths
                        )
                    )
                    o_ok = (
                        not leaked
                        and not mutating
                        and not has_sec_schemes
                        and not dangling_refs
                        and has_expected
                        and len(paths) > 0
                    )
                    detail = (
                        f"status=200, openapi={_sanitize_text(spec.get('openapi'), 32)}, paths={len(paths)}, "
                        f"leaked={leaked}, mutating={mutating}, secSchemes={has_sec_schemes}, "
                        f"dangling_refs={dangling_refs}, has_expected={has_expected}"
                    )
            except Exception as exc:
                detail = f"status={o_code}, json_error={_sanitize_text(exc)}"
        checks.append(_check("public_openapi", o_ok, detail))

    # 5. Level 3 requires MCP path + strict refusal check when unauthenticated
    if require_level >= 3 and not check_unauth_mcp_path:
        checks.append(
            _check(
                "unauth_mcp_rejected",
                False,
                "Level 3 verification requires --check-unauth-mcp-path.",
            )
        )
    elif check_unauth_mcp_path:
        payload = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}).encode("utf-8")
        m_code, _, m_body = _fetch(
            base + check_unauth_mcp_path,
            method="POST",
            body=payload,
            headers={"Content-Type": "application/json"},
            allow_private=allow_private,
        )
        strict_401 = require_mcp_401 or (require_level >= 3 and not allow_disabled_mcp)
        expected = (401,) if strict_401 else (401, 403)
        if m_code == 0:
            mcp_detail = f"POST {check_unauth_mcp_path} without token -> status=0, err={_sanitize_text(m_body)}"
        elif m_code == 403 and strict_401:
            mcp_detail = (
                f"POST {check_unauth_mcp_path} returned 403 (MCP disabled; token lock not tested). "
                "Enable MCP to test 401 enforcement, or pass --allow-disabled-mcp to accept disabled default."
            )
        else:
            mcp_detail = f"POST {check_unauth_mcp_path} without token -> status={m_code} (expected {expected})"
        checks.append(_check("unauth_mcp_rejected", m_code in expected, mcp_detail))

    verdict = "PASS" if all(c["passed"] for c in checks) else "FAIL"
    return {"verdict": verdict, "base_url": _sanitize_text(base), "require_level": require_level, "checks": checks}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_man = sub.add_parser("verify-manifest", help="Validate an install-manifest.json file.")
    p_man.add_argument("path", type=Path)

    p_live = sub.add_parser("verify-live", help="Verify a running server's agent-ready surface.")
    p_live.add_argument("base_url")
    p_live.add_argument("--require-level", type=int, default=2, choices=[0, 1, 2, 3])
    p_live.add_argument("--health-path", default="/health")
    p_live.add_argument("--public-openapi-path", default="/api/public/openapi.json")
    p_live.add_argument(
        "--forbidden-prefix",
        action="append",
        dest="forbidden_prefixes",
        default=None,
        help="Path prefix that must NEVER appear in public OpenAPI (repeatable).",
    )
    p_live.add_argument("--expect-public-prefix", default=None)
    p_live.add_argument("--check-unauth-mcp-path", default=None)
    mcp_flag_group = p_live.add_mutually_exclusive_group()
    mcp_flag_group.add_argument(
        "--require-mcp-401",
        action="store_true",
        help="Require strict 401 on unauthenticated MCP check (default for --require-level 3).",
    )
    mcp_flag_group.add_argument(
        "--allow-disabled-mcp",
        action="store_true",
        help="Accept HTTP 403 (MCP disabled by default) when verifying Level 3.",
    )
    p_live.add_argument(
        "--allow-private",
        action="store_true",
        help="Allow non-loopback private/link-local/metadata IP targets during verify-live.",
    )

    args = parser.parse_args(argv)
    if args.cmd == "verify-manifest":
        res = verify_manifest_file(args.path)
    elif args.cmd == "verify-live":
        forbidden = tuple(args.forbidden_prefixes) if args.forbidden_prefixes else DEFAULT_FORBIDDEN_PREFIXES
        res = verify_live_target(
            args.base_url,
            require_level=args.require_level,
            health_path=args.health_path,
            public_openapi_path=args.public_openapi_path,
            forbidden_prefixes=forbidden,
            expect_public_prefix=args.expect_public_prefix,
            check_unauth_mcp_path=args.check_unauth_mcp_path,
            require_mcp_401=args.require_mcp_401,
            allow_disabled_mcp=args.allow_disabled_mcp,
            allow_private=args.allow_private,
        )
    else:
        return 2

    print(json.dumps(res, indent=2))
    return 0 if res["verdict"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
