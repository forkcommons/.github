"""Tests (including planted-fault tests) for forkcommons-agent-check."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import sys
import tempfile
import threading
import unittest

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parent.parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import agent_check  # noqa: E402


def valid_manifest() -> dict:
    return {
        "schema_version": "1.0",
        "product": "ExampleApp",
        "version": "1.0.0",
        "license": "Apache-2.0",
        "homepage": "https://example.org/",
        "repository": "https://github.com/forkcommons/example",
        "agent_readiness_level": 2,
        "platforms": [
            {
                "os": "windows",
                "arch": "x64",
                "install_kind": "exe",
                "download_url": "https://github.com/forkcommons/example/releases/download/v1.0.0/setup.exe",
                "checksums_url": "https://github.com/forkcommons/example/releases/download/v1.0.0/SHA256SUMS.txt",
                "silent_install": "setup.exe /VERYSILENT",
            }
        ],
        "health_endpoints": ["/health"],
        "doctor_command": "example doctor --json",
        "public_endpoints": {
            "robots_txt": "/robots.txt",
            "llms_txt": "/llms.txt",
            "openapi_public": "/api/public/openapi.json",
            "api_base": "/api/public",
        },
        "operator_controls": {
            "public_agents_default": True,
            "ai_training_default": False,
            "delegated_agents_default": False,
            "token_auth": "scoped-bearer",
        },
        "human_only_gates": ["Release approval"],
    }


class AgentCheckTests(unittest.TestCase):
    def test_valid_manifest_passes_and_matches_schema_keys(self) -> None:
        schema = json.loads(
            (REPO_ROOT / "schemas" / "install-manifest.v1.schema.json").read_text(encoding="utf-8")
        )
        self.assertEqual(set(schema["properties"].keys()), agent_check.TOP_ALLOWED_KEYS)
        self.assertEqual(
            set(schema["properties"]["platforms"]["items"]["properties"].keys()),
            agent_check.PLATFORM_ALLOWED_KEYS,
        )
        self.assertEqual(
            set(schema["properties"]["public_endpoints"]["properties"].keys()),
            agent_check.PUBLIC_ALLOWED_KEYS,
        )
        self.assertEqual(
            set(schema["properties"]["operator_controls"]["properties"].keys()),
            agent_check.OPERATOR_ALLOWED_KEYS,
        )

        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "install-manifest.json"
            p.write_text(json.dumps(valid_manifest()), encoding="utf-8")
            res = agent_check.verify_manifest_file(p)
            self.assertEqual(res["verdict"], "PASS", res)

    def test_planted_faults_invalid_manifest_types_and_unknown_keys(self) -> None:
        bad_url = valid_manifest()
        bad_url["platforms"][0]["download_url"] = "http://insecure.example.org/setup.exe"
        self.assertEqual(agent_check.validate_manifest_data(bad_url)["verdict"], "FAIL")

        bad_level3 = valid_manifest()
        bad_level3["agent_readiness_level"] = 3
        bad_level3["operator_controls"]["token_auth"] = "none"
        self.assertEqual(agent_check.validate_manifest_data(bad_level3)["verdict"], "FAIL")

        # Unhashable list for os / install_kind / token_auth must FAIL cleanly without TypeError
        bad_type = valid_manifest()
        bad_type["platforms"][0]["os"] = []
        self.assertEqual(agent_check.validate_manifest_data(bad_type)["verdict"], "FAIL")

        bad_extra = valid_manifest()
        bad_extra["unknown_field"] = 123
        self.assertEqual(agent_check.validate_manifest_data(bad_extra)["verdict"], "FAIL")

        bad_null_pe = valid_manifest()
        bad_null_pe["operator_controls"]["policy_endpoints"] = None
        self.assertEqual(agent_check.validate_manifest_data(bad_null_pe)["verdict"], "FAIL")

        bad_space_url = valid_manifest()
        bad_space_url["homepage"] = "https:// "
        self.assertEqual(agent_check.validate_manifest_data(bad_space_url)["verdict"], "FAIL")

        bad_proto_rel = valid_manifest()
        bad_proto_rel["public_endpoints"]["api_base"] = "//evil.com"
        self.assertEqual(agent_check.validate_manifest_data(bad_proto_rel)["verdict"], "FAIL")

    def test_robots_group_boundary_and_wildcards(self) -> None:
        # No blank line between User-agent: * (Disallow: /) and User-agent: Googlebot (Allow: /)
        robots = "User-agent: *\nDisallow: /\nUser-agent: Googlebot\nAllow: /\n"
        allows, disallows, _ = agent_check._parse_robots_rules(robots, target_agents=("*",))
        self.assertFalse(agent_check._is_path_allowed_by_robots("/llms.txt", allows, disallows))

        # Wildcard Disallow: /* must block /api/public/
        allows2, disallows2, _ = agent_check._parse_robots_rules(
            "User-agent: *\nDisallow: /*\n", target_agents=("*",)
        )
        self.assertFalse(agent_check._is_path_allowed_by_robots("/api/public/", allows2, disallows2))

        # Comment-only line inside group must NOT drop subsequent Disallow
        allows3, disallows3, _ = agent_check._parse_robots_rules(
            "User-agent: *\n# comment inside group\nDisallow: /\n", target_agents=("*",)
        )
        self.assertFalse(agent_check._is_path_allowed_by_robots("/llms.txt", allows3, disallows3))

        # UTF-8 BOM must not break first User-agent directive
        allows4, disallows4, _ = agent_check._parse_robots_rules(
            "\ufeffUser-agent: *\nDisallow: /\n", target_agents=("*",)
        )
        self.assertFalse(agent_check._is_path_allowed_by_robots("/llms.txt", allows4, disallows4))

        # Specific bot group overrides * (RFC 9309), not merges
        groups = agent_check._parse_robots_groups(
            "User-agent: *\nAllow: /llms.txt\n\nUser-agent: Claude-User\nDisallow: /\n"
        )
        c_allows, c_disallows, _ = agent_check._effective_robots_rules(groups, "Claude-User")
        self.assertFalse(agent_check._is_path_allowed_by_robots("/llms.txt", c_allows, c_disallows))

        # ReDoS resistance on adversarial multi-wildcard pattern (must complete in milliseconds)
        import time
        t0 = time.monotonic()
        self.assertFalse(agent_check._robots_rule_matches("/" + "*a" * 30 + "b$", "/" + "a" * 40))
        self.assertLess(time.monotonic() - t0, 0.25)

    def test_verify_live_passes_and_catches_planted_leaks_and_blocks(self) -> None:
        state = {
            "robots": "User-agent: *\nContent-Signal: search=yes, ai-input=yes, ai-train=no\nAllow: /api/public/\nDisallow: /api/staff/\n",
            "robots_ctype": "text/plain",
            "llms": "# ExampleApp\nPublic API: /api/public/openapi.json\n",
            "llms_ctype": "text/plain",
            "health": {"status": "healthy"},
            "openapi": {
                "openapi": "3.1.0",
                "paths": {
                    "/health": {"get": {}},
                    "/api/public/catalog": {"get": {}},
                },
            },
            "mcp_status": 401,
        }

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:
                return

            def do_GET(self) -> None:
                if self.path == "/robots.txt":
                    self._send(200, str(state["robots_ctype"]), state["robots"].encode("utf-8"))
                elif self.path == "/llms.txt":
                    self._send(200, str(state["llms_ctype"]), state["llms"].encode("utf-8"))
                elif self.path == "/health":
                    self._send(200, "application/json", json.dumps(state["health"]).encode("utf-8"))
                elif self.path == "/api/public/openapi.json":
                    self._send(200, "application/json", json.dumps(state["openapi"]).encode("utf-8"))
                else:
                    self._send(404, "text/plain", b"not found")

            def do_POST(self) -> None:
                # Drain request body so Windows TCP stack never resets unread POST sockets.
                length = int(self.headers.get("Content-Length") or "0")
                if length > 0:
                    self.rfile.read(length)
                if self.path == "/api/v1/agent/mcp":
                    self._send(state["mcp_status"], "application/json", b"{}")
                elif self.path == "/redirect-cross":
                    self.send_response(302)
                    self.send_header("Location", "https://example.invalid/evil")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                else:
                    self._send(404, "text/plain", b"not found")

            def _send(self, code: int, ctype: str, body: bytes) -> None:
                self.send_response(code)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            base = f"http://127.0.0.1:{port}"
            ok_res = agent_check.verify_live_target(
                base,
                require_level=3,
                expect_public_prefix="/api/public/",
                check_unauth_mcp_path="/api/v1/agent/mcp",
                require_mcp_401=True,
            )
            self.assertEqual(ok_res["verdict"], "PASS", ok_res)

            # Level 3 without --check-unauth-mcp-path must FAIL
            missing_mcp = agent_check.verify_live_target(base, require_level=3)
            self.assertEqual(missing_mcp["verdict"], "FAIL")

            # Planted fault 1: robots.txt disallows /api/public/
            state["robots"] = "User-agent: *\nDisallow: /api/\n"
            bad_robots = agent_check.verify_live_target(
                base, require_level=2, expect_public_prefix="/api/public/"
            )
            self.assertEqual(bad_robots["verdict"], "FAIL")

            # Planted fault 2: public OpenAPI leaks /api/v1/agent/tokens
            state["robots"] = "User-agent: *\nAllow: /api/public/\n"
            state["openapi"]["paths"]["/api/v1/agent/tokens"] = {"get": {}}
            bad_openapi = agent_check.verify_live_target(base, require_level=2)
            self.assertEqual(bad_openapi["verdict"], "FAIL")

            # Planted fault 2b: traversal path /api/public/../staff/secret, publishing leak, mutating method, securitySchemes, dangling ref
            state["robots"] = "User-agent: *\nAllow: /api/public/\n"
            for bad_spec in (
                {"openapi": "3.1.0", "paths": {"/api/public/../staff/secret": {"get": {}}}},
                {"openapi": "3.1.0", "paths": {"/api/v1/publishing/x": {"get": {}}}},
                {"openapi": "3.1.0", "paths": {"/api/public/catalog": {"post": {}}}},
                {
                    "openapi": "3.1.0",
                    "paths": {"/api/public/catalog": {"get": {}}},
                    "components": {"securitySchemes": {"BearerAuth": {"type": "http"}}},
                },
                {
                    "openapi": "3.1.0",
                    "paths": {
                        "/api/public/catalog": {
                            "get": {"responses": {"200": {"$ref": "#/components/schemas/Missing"}}}
                        }
                    },
                },
            ):
                state["openapi"] = bad_spec
                self.assertEqual(
                    agent_check.verify_live_target(base, require_level=2)["verdict"],
                    "FAIL",
                    bad_spec,
                )

            # Planted fault 2c: SPA 200 text/html fallback on /llms.txt
            state["openapi"] = {
                "openapi": "3.1.0",
                "paths": {"/health": {"get": {}}, "/api/public/catalog": {"get": {}}},
            }
            state["llms"] = "<!doctype html><html><body>SPA</body></html>"
            state["llms_ctype"] = "text/html"
            self.assertEqual(
                agent_check.verify_live_target(base, require_level=2)["verdict"],
                "FAIL",
            )
            state["llms"] = "# ExampleApp\nPublic API: /api/public/openapi.json\n"
            state["llms_ctype"] = "text/plain"

            # Planted fault 2d: Claude-User allows /llms.txt but disallows /api/public/
            state["robots"] = (
                "User-agent: *\nAllow: /api/public/\n\n"
                "User-agent: Claude-User\nAllow: /llms.txt\nDisallow: /api/\n"
            )
            self.assertEqual(
                agent_check.verify_live_target(
                    base, require_level=2, expect_public_prefix="/api/public/"
                )["verdict"],
                "FAIL",
            )
            state["robots"] = "User-agent: *\nAllow: /api/public/\n"

            # Planted fault 3: unauthenticated MCP returns 200 instead of 401
            state["mcp_status"] = 200
            bad_mcp = agent_check.verify_live_target(
                base, require_level=3, check_unauth_mcp_path="/api/v1/agent/mcp"
            )
            self.assertEqual(bad_mcp["verdict"], "FAIL")

            # Planted fault 4: Level 3 with MCP disabled (403) fails unless allow_disabled_mcp=True
            state["mcp_status"] = 403
            disabled_fail = agent_check.verify_live_target(
                base, require_level=3, check_unauth_mcp_path="/api/v1/agent/mcp"
            )
            self.assertEqual(disabled_fail["verdict"], "FAIL")
            self.assertIn("403", disabled_fail["checks"][-1]["detail"])
            disabled_ok = agent_check.verify_live_target(
                base,
                require_level=3,
                check_unauth_mcp_path="/api/v1/agent/mcp",
                allow_disabled_mcp=True,
            )
            self.assertEqual(disabled_ok["verdict"], "PASS", disabled_ok)

            # Planted fault 5: OpenAPI leak bypasses (case, double-encoding, backslash, matrix param, webhook, external $ref)
            for bypass_spec in (
                {"openapi": "3.1.0", "paths": {"/API/STAFF/secret": {"get": {}}}},
                {"openapi": "3.1.0", "paths": {"/api/%252fstaff/secret": {"get": {}}}},
                {"openapi": "3.1.0", "paths": {"/api\\staff\\secret": {"get": {}}}},
                {"openapi": "3.1.0", "paths": {"/api/staff;v=1/secret": {"get": {}}}},
                {"openapi": "3.1.0", "paths": {"/health;/api/staff/secret": {"get": {}}}},
                {"openapi": "3.1.0", "paths": {"/api/public;x=1/../staff/secret": {"get": {}}}},
                {"openapi": "3.1.0", "paths": {"/api/%25252525252fstaff/secret": {"get": {}}}},
                {"openapi": "3.1.0", "paths": {"/health": {"get": {}}}, "webhooks": {"staff": {"post": {}}}},
                {
                    "openapi": "3.1.0",
                    "paths": {
                        "/api/public/catalog": {
                            "get": {"responses": {"200": {"$ref": "https://evil.example/schema.json"}}}
                        }
                    },
                },
            ):
                state["openapi"] = bypass_spec
                self.assertEqual(
                    agent_check.verify_live_target(base, require_level=2)["verdict"],
                    "FAIL",
                    bypass_spec,
                )

            # Planted fault 6: robots.txt HTML fallback (plain content-type sniffed)
            state["openapi"] = {
                "openapi": "3.1.0",
                "paths": {"/health": {"get": {}}, "/api/public/catalog": {"get": {}}},
            }
            state["robots"] = "<html><body>SPA fallback</body></html>"
            state["robots_ctype"] = "text/plain"
            self.assertEqual(
                agent_check.verify_live_target(base, require_level=2)["verdict"],
                "FAIL",
            )
            state["robots"] = "User-agent: *\nAllow: /api/public/\n"

            # Planted fault 7: 100-iteration loopback POST stability check (Windows socket flake guard)
            state["mcp_status"] = 401
            for _ in range(100):
                res_loop = agent_check.verify_live_target(
                    base, require_level=3, check_unauth_mcp_path="/api/v1/agent/mcp"
                )
                self.assertEqual(res_loop["verdict"], "PASS", res_loop)
        finally:
            server.shutdown()
            server.server_close()

        # Unreachable port returns clean FAIL JSON with error detail (status=0)
        down_res = agent_check.verify_live_target(base, require_level=1)
        self.assertEqual(down_res["verdict"], "FAIL")
        self.assertIn("err=", down_res["checks"][0]["detail"])

    def test_unreleased_main_level_and_ssrf_and_exit_codes(self) -> None:
        # unreleased_main_level valid: version ships Level 1, main has Level 3
        m = valid_manifest()
        m["agent_readiness_level"] = 1
        m["unreleased_main_level"] = 3
        m["public_endpoints"]["mcp_agent"] = "/api/v1/agent/mcp"
        self.assertEqual(agent_check.validate_manifest_data(m)["verdict"], "PASS")

        # unreleased_main_level < agent_readiness_level must FAIL
        m_bad = valid_manifest()
        m_bad["agent_readiness_level"] = 2
        m_bad["unreleased_main_level"] = 1
        self.assertEqual(agent_check.validate_manifest_data(m_bad)["verdict"], "FAIL")

        # Metadata IP & CGNAT (100.64.0.0/10) blocked unless allow_private=True
        self.assertIsNotNone(
            agent_check._check_target_ip_allowed("http://169.254.169.254/latest", allow_private=False)
        )
        self.assertIsNotNone(
            agent_check._check_target_ip_allowed("http://100.100.100.200/latest", allow_private=False)
        )
        self.assertIsNone(
            agent_check._check_target_ip_allowed("http://127.0.0.1:8080/health", allow_private=False)
        )
        self.assertIsNone(
            agent_check._check_target_ip_allowed("http://169.254.169.254/latest", allow_private=True)
        )

        # CLI bad scheme returns exit 1
        self.assertEqual(agent_check.main(["verify-live", "file:///etc/passwd"]), 1)

        # Same-origin redirect handler rejects cross-origin targets
        handler = agent_check._SameOriginRedirectHandler()
        import urllib.request
        req = urllib.request.Request("http://127.0.0.1:8080/robots.txt")
        self.assertIsNone(handler.redirect_request(req, None, 302, "Found", {}, "https://evil.invalid/x"))

        # HTML detection helper catches XHTML and text/plain HTML bodies
        self.assertTrue(agent_check._looks_like_html({"content-type": "application/xhtml+xml"}, "ok"))
        self.assertTrue(agent_check._looks_like_html({"content-type": "text/plain"}, "  <!DOCTYPE html>"))
        self.assertFalse(agent_check._looks_like_html({"content-type": "text/plain"}, "User-agent: *"))


if __name__ == "__main__":
    unittest.main()
