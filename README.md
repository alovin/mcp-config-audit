# mcp-config-audit

Audit an MCP client config **before** you connect to its servers — offline,
in one file, with no account and no API key.

MCP servers can read your files, hold your API keys and act in your
accounts, yet the decision to trust one usually rests on a JSON block you
pasted from a README. This tool statically inspects that block (it never
launches a server and never contacts a URL) and flags the risky shapes:

- **Plaintext credentials** in `env`/`headers` (values always redacted;
  `${ENV_VAR}` interpolation is recognized and left alone)
- **Shell pipelines** — `curl … | sh`, `bash -c`, `sudo`
- **Unpinned packages** fetched at launch (`npx -y @scope/server`,
  `@latest`), so a new release can't silently change what runs
- **Broad filesystem roots** (`/`, `~`, `$HOME`) and Docker escapes
  (`--privileged`, host network, mounting `/` into the container)
- **Plaintext-HTTP remotes** and credentials embedded in server URLs
- **Drift detection**: save a `--json` report as a baseline and later runs
  report added/removed/changed servers. Secret *values* are excluded from
  fingerprints, so rotating a token is not drift — changing the command is.

## Usage

```sh
python3 mcp_config_audit.py examples/claude_desktop_config.json
python3 mcp_config_audit.py ~/.config/claude/claude_desktop_config.json --json > baseline.json
python3 mcp_config_audit.py ~/.config/claude/claude_desktop_config.json --baseline baseline.json
```

Exit codes: `0` clean, `1` a server scored at/above `--threshold`
(default 40) or drift was found, `2` unreadable config — so it drops into
a pre-commit hook or CI as-is. `--allow <name>` exempts a server you have
reviewed by hand.

Scores are transparent and additive: critical 40, high 25, medium 12,
low 5, capped at 100 per server; verdicts are `ok` / `review` / `block`.

## Honest boundaries

Static analysis sees the *config*, not behavior. A pinned, clean-looking
server can still misbehave at runtime; this tool complements — and does
not replace — sandbox execution, code review, or least-privilege tokens.
Pattern matching has false positives and false negatives; treat `review`
as "read this line yourself", not as a verdict.

## Tests

```sh
python3 -m unittest discover -s tests -v
```

## Inspiration

Clean-room reimplementation of the core idea behind
[Plumbline](https://www.producthunt.com/products/plumbline)
(Product Hunt, 2026-12-17, #15), which runs MCP servers in a sandbox and
publishes signed verdicts. This project is an independent, offline,
config-only take on the same question — *what will this server actually be
able to do?* — with original code and no Plumbline assets. MIT licensed.
