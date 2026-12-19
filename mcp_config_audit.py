#!/usr/bin/env python3
"""Audit an MCP client config before you connect to its servers.

Static, offline analysis only: this tool never launches a server, never
contacts a URL, and never prints secret values. It flags the risky shapes
that hide in an ``mcpServers`` block -- plaintext credentials, shell
pipelines, unpinned packages fetched at launch, broad filesystem roots,
privileged containers and plaintext-HTTP remotes -- and can diff a config
against a saved baseline so silent changes surface in review.

Inspired by Plumbline (Product Hunt, 2026-12-17):
https://www.producthunt.com/products/plumbline
Original clean-room implementation; no Plumbline code or assets are used.
It does not reproduce Plumbline's sandbox execution or signed verdicts.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path
from urllib.parse import urlparse

SEVERITY_SCORE = {"critical": 40, "high": 25, "medium": 12, "low": 5}
SECRET_KEY = re.compile(r"(token|secret|password|passwd|api[_-]?key|auth|credential|private)", re.I)
PLACEHOLDER = re.compile(r"^(\$\{[^}]+\}|\$[A-Z_][A-Z0-9_]*|<[^>]+>|env:.*)$")
BROAD_PATHS = {"/", "~", "$HOME", "${HOME}", "/Users", "/home", "C:\\", "C:/", "..", "../"}
SHELL_PIPE = re.compile(r"\b(curl|wget)\b[^|]*\|\s*(sudo\s+)?(sh|bash|zsh)\b")
UNPINNED_RUNNERS = {"npx", "uvx", "pipx", "bunx", "pnpm"}


def load_servers(data: object) -> dict[str, dict]:
    """Accept the common MCP config shapes and return {name: server}."""
    if not isinstance(data, dict):
        raise ValueError("config root must be a JSON object")
    for key in ("mcpServers", "servers", "mcp_servers"):
        block = data.get(key)
        if isinstance(block, dict):
            return {str(k): v for k, v in block.items() if isinstance(v, dict)}
    if data and all(isinstance(v, dict) for v in data.values()):
        return {str(k): v for k, v in data.items()}
    raise ValueError("no mcpServers/servers block found")


def _finding(code: str, severity: str, message: str) -> dict:
    return {"code": code, "severity": severity, "message": message}


def _is_secret_value(value: object) -> bool:
    return (
        isinstance(value, str)
        and len(value) >= 8
        and not PLACEHOLDER.match(value.strip())
    )


def audit_server(name: str, server: dict) -> list[dict]:
    findings: list[dict] = []
    command = str(server.get("command", "") or "")
    args = [str(a) for a in server.get("args", []) or []]
    joined = " ".join([command, *args])
    base = Path(command).name if command else ""

    if SHELL_PIPE.search(joined):
        findings.append(_finding("shell-pipe-install", "critical",
                                 "downloads code and pipes it into a shell"))
    if base in {"sh", "bash", "zsh", "cmd", "powershell"} and any(
        a in {"-c", "/c", "-Command"} for a in args
    ):
        findings.append(_finding("shell-command", "high",
                                 f"runs through a shell ({base} -c); review the full command string"))
    if base == "sudo" or "sudo " in joined:
        findings.append(_finding("sudo", "critical", "requests elevated privileges"))
    if "--privileged" in args:
        findings.append(_finding("docker-privileged", "critical",
                                 "container runs --privileged (host-level access)"))
    if "--network=host" in args or ("--network" in args and "host" in args):
        findings.append(_finding("docker-host-network", "high",
                                 "container shares the host network namespace"))
    for arg in args:
        if arg.startswith(("-v", "--volume")) or ":/" in arg:
            host = arg.split(":", 1)[0].removeprefix("-v").removeprefix("--volume=")
            if host in BROAD_PATHS or host in {"/etc", "/var", "/root"}:
                findings.append(_finding("broad-volume", "critical",
                                         f"mounts host path {host!r} into the container"))
        if arg in BROAD_PATHS:
            findings.append(_finding("broad-filesystem-root", "high",
                                     f"grants access to broad path {arg!r}"))
        if arg in {"--allow-all", "--dangerously-skip-permissions", "--yolo"}:
            findings.append(_finding("allow-all", "high", f"passes {arg} (permission checks off)"))

    if base in UNPINNED_RUNNERS:
        pkgs = [a for a in args if not a.startswith("-")]
        for pkg in pkgs[:1]:
            pinned = bool(re.search(r"(@\d|==|~=|>=?\d)", pkg)) and not pkg.endswith("@latest")
            if pkg.endswith("@latest"):
                findings.append(_finding("unpinned-package", "high",
                                         f"{base} fetches {pkg!r} (@latest) at launch"))
            elif not pinned:
                findings.append(_finding("unpinned-package", "medium",
                                         f"{base} fetches unpinned package {pkg!r} at launch; "
                                         "a new release changes what runs without a config diff"))
        if any(a in {"-y", "--yes"} for a in args):
            findings.append(_finding("auto-yes", "low",
                                     "auto-confirms package installation (-y)"))

    for section in ("env", "headers"):
        block = server.get(section) or {}
        if isinstance(block, dict):
            for key, value in block.items():
                if SECRET_KEY.search(str(key)) and _is_secret_value(value):
                    findings.append(_finding(
                        "plaintext-secret", "high",
                        f"{section}.{key} holds a plaintext credential in the config file "
                        "(value redacted); prefer ${ENV_VAR} interpolation"))

    url = str(server.get("url", "") or "")
    if url:
        parsed = urlparse(url)
        if parsed.scheme == "http" and parsed.hostname not in {"localhost", "127.0.0.1", "::1"}:
            findings.append(_finding("plaintext-http", "high",
                                     f"remote server over plaintext HTTP ({parsed.hostname})"))
        if parsed.username or parsed.password:
            findings.append(_finding("url-credentials", "high",
                                     "credentials embedded in the server URL (redacted)"))
    if not command and not url:
        findings.append(_finding("no-transport", "medium",
                                 "neither command nor url: cannot tell how this server runs"))
    return findings


def fingerprint(server: dict) -> str:
    """Hash of the behavior-defining fields; secret *values* are excluded,
    secret *names* are included so adding a credential still shows as drift."""
    env = server.get("env") or {}
    headers = server.get("headers") or {}
    material = {
        "command": server.get("command"),
        "args": server.get("args"),
        "url": server.get("url"),
        "env_keys": sorted(env) if isinstance(env, dict) else [],
        "header_keys": sorted(headers) if isinstance(headers, dict) else [],
    }
    return hashlib.sha256(json.dumps(material, sort_keys=True).encode()).hexdigest()[:16]


def diff_baseline(servers: dict[str, dict], baseline: dict) -> list[dict]:
    old = baseline.get("fingerprints", {})
    changes = []
    for name in sorted(set(old) | set(servers)):
        if name not in old:
            changes.append({"server": name, "change": "added"})
        elif name not in servers:
            changes.append({"server": name, "change": "removed"})
        elif fingerprint(servers[name]) != old[name]:
            changes.append({"server": name, "change": "changed"})
    return changes


def audit(servers: dict[str, dict]) -> dict:
    report_servers = {}
    for name, server in servers.items():
        findings = audit_server(name, server)
        score = min(100, sum(SEVERITY_SCORE[f["severity"]] for f in findings))
        verdict = "block" if score >= 40 else "review" if score >= 12 else "ok"
        report_servers[name] = {"score": score, "verdict": verdict,
                                "fingerprint": fingerprint(server), "findings": findings}
    worst = max((s["score"] for s in report_servers.values()), default=0)
    return {"servers": report_servers, "worst_score": worst,
            "fingerprints": {n: s["fingerprint"] for n, s in report_servers.items()}}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("config", help="MCP config JSON file")
    parser.add_argument("--json", action="store_true", help="machine-readable report")
    parser.add_argument("--threshold", type=int, default=40,
                        help="exit 1 when any server scores at or above this (default 40)")
    parser.add_argument("--baseline", help="previous --json report; report added/removed/changed servers")
    parser.add_argument("--allow", action="append", default=[],
                        help="server name exempt from the threshold (repeatable)")
    ns = parser.parse_args(argv)

    try:
        data = json.loads(Path(ns.config).read_text(encoding="utf-8"))
        servers = load_servers(data)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    report = audit(servers)
    if ns.baseline:
        try:
            baseline = json.loads(Path(ns.baseline).read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            print(f"error: cannot read baseline: {exc}", file=sys.stderr)
            return 2
        report["changes_since_baseline"] = diff_baseline(servers, baseline)

    if ns.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        for name, s in report["servers"].items():
            print(f"{name}: score {s['score']} ({s['verdict']})")
            for f in s["findings"]:
                print(f"  [{f['severity']}] {f['code']}: {f['message']}")
        for change in report.get("changes_since_baseline", []):
            print(f"drift: {change['server']} {change['change']} since baseline")
        if not report["servers"]:
            print("no servers found")

    drift = bool(report.get("changes_since_baseline"))
    over = any(s["score"] >= ns.threshold and name not in ns.allow
               for name, s in report["servers"].items())
    return 1 if (over or drift) else 0


if __name__ == "__main__":
    raise SystemExit(main())
