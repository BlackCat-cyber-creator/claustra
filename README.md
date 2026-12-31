<div align="center">

![Claustra banner](assets/banner.svg)

# Claustra

**See through your CORS policy.**

[![ci](https://github.com/BlackCat-cyber-creator/claustra/actions/workflows/ci.yml/badge.svg)](https://github.com/BlackCat-cyber-creator/claustra/actions/workflows/ci.yml)
[![license](https://img.shields.io/github/license/BlackCat-cyber-creator/claustra?color=blue)](LICENSE)
[![python](https://img.shields.io/badge/python-3.11%2B-blue)](https://www.python.org/)

Local CORS misconfiguration scanner with an interactive HTML report, zero dependencies and CI exit codes.

</div>

Browsers treat CORS as a boundary. Plenty of servers treat it as a string prefix check, a reflected header, or a wildcard with credentials bolted on. Claustra sends a small set of `Origin` probes to an endpoint you own, compares the headers that come back, and writes one self-contained HTML report with the evidence and the fixed header line.

![Claustra terminal demo: scanning local lab endpoints](assets/demo.svg)

A sample report generated from the local lab server is in [`docs/index.html`](docs/index.html).

## Quickstart

Requires Python 3.11 or newer. No packages, no build step, no account.

```bash
git clone https://github.com/BlackCat-cyber-creator/claustra.git
cd claustra

# 1. Start the local lab server (deliberately misconfigured endpoints on 127.0.0.1)
python examples/lab_server.py --port 8899

# 2. In a second terminal, scan one endpoint and write the HTML report
python -m claustra http://127.0.0.1:8899/reflect-cred --html report.html

# 3. Scan several endpoints as a CI-style gate (exit 1 on high findings)
python -m claustra http://127.0.0.1:8899/reflect-cred http://127.0.0.1:8899/secure --fail-on high

# 4. Run the tests (26 tests, all against the same localhost fixture)
python -m unittest discover -s tests
```

Actual output on 2026-12-29 (Python 3.13.5, Windows):

```text
Target: http://127.0.0.1:8899/reflect-cred (HTTP 200, 3 probes)
  HIGH   reflect_credentials    Arbitrary origin reflected with credentials
         origin: https://evil.example | ACAO: https://evil.example | ACAC: true | Vary: Origin
```

The preflight probe adds a separate finding only when OPTIONS reveals something the GET probes did not, such as permissive methods or headers on `/preflight-echo`.

## What it checks

| Check | Severity | What it catches |
|---|---|---|
| `reflect_credentials` | high | Any origin is echoed in `Access-Control-Allow-Origin` while credentials are allowed |
| `reflect_any` | medium | Any origin is echoed without credentials |
| `wildcard_credentials` | medium | `*` combined with `Access-Control-Allow-Credentials: true` (invalid in browsers, broken policy) |
| `null_origin` | medium / high | `Origin: null` is accepted (high with credentials) |
| `lookalike_origin` | medium / high | A domain that only resembles the target host is trusted (`host.evil.example`, `evilhost`) |
| `insecure_subdomain` | low / medium | An `http://sub.<host>` origin is trusted (medium with credentials) |
| `any_subdomain` | low / medium | Any `https://sub.<host>` origin is trusted (medium with credentials) |
| `http_origin_trusted` | medium / high | The `http://` version of an HTTPS host is trusted |
| `preflight_reflection` | low / medium / high | OPTIONS preflight reflects an arbitrary origin, especially with methods or headers such as `PUT` and `Authorization` |
| `vary_origin_missing` | low | A per-request `Access-Control-Allow-Origin` response has no `Vary: Origin` |
| `wildcard_public` | info | Plain `*` without credentials (normal for public APIs, reported for completeness) |

## How it probes

The scanner is deliberately small and polite:

- Two GET probes with arbitrary origins (`https://evil.example`, `http://evil.example`) decide whether the endpoint reflects any origin. When it does, host-specific probes are skipped because the finding already covers them.
- Otherwise it probes `null`, two look-alike hosts derived from the target hostname, `https://sub.<host>`, `http://sub.<host>`, and for HTTPS targets the `http://` downgrade origin. `--origin` adds your own origins as extra probes.
- One OPTIONS preflight request with `Access-Control-Request-Method: PUT` and `Access-Control-Request-Headers: authorization, x-claustra-test` checks the preflight policy. Pass `--no-preflight` to skip it.
- No crawling, no payloads, no brute force, no authentication attempts. Use `--header "Cookie: ..."` when you need to check a real session policy on your own service.
- HTTPS uses the system CA store. There is no `--insecure` flag.

## Interactive HTML report

`--html report.html` writes a single static file with inline CSS and JavaScript and no external requests:

- Summary counts for high, medium, low and info findings.
- Severity filters and a text filter across checks, origins and detail text.
- Per-finding evidence: the Origin sent, response status, CORS headers and `Vary`.
- Fix text and reference links for each check.

The report is meant to be attached to a PR or a ticket. It does not phone home.

## CI gate and JSON output

```bash
# Fail the job on high findings only
python -m claustra https://api.example.com/account --fail-on high --html cors-report.html

# Machine-readable output
python -m claustra https://api.example.com/account --json > cors-report.json
```

| Exit code | Meaning |
|---|---|
| `0` | No finding at or above `--fail-on` (the default `none` never fails on findings) |
| `1` | At least one finding at or above `--fail-on` |
| `2` | A target could not be scanned or arguments were invalid |

The JSON report contains `tool`, `version`, `generated_at`, `summary` and one entry per target with its findings, evidence and references.

## Options

| Option | Default | Purpose |
|---|---|---|
| `--html PATH` | off | Write the self-contained HTML report |
| `--json` | off | Print JSON to stdout instead of text |
| `--fail-on LEVEL` | `none` | Exit 1 at `info`, `low`, `medium` or `high` and above |
| `--timeout SECONDS` | `5` | Per-request timeout |
| `--origin ORIGIN` | none | Add an extra Origin probe (repeatable) |
| `--header "Name: value"` | none | Add a request header (repeatable) |
| `--no-preflight` | off | Skip the OPTIONS probe |
| `--note TEXT` | none | Show a note at the top of the HTML report |

## Limitations and scope

- Use Claustra only on origins you own or have written permission to test. It sends a handful of ordinary `Origin` headers to the exact URL you pass.
- It audits response headers; it does not run a browser, crawl paths, execute JavaScript or test application authorization logic.
- A reflected origin without credentials is reported as medium because impact depends on what the endpoint returns. A plain `*` without credentials is informational, not a vulnerability.
- Look-alike and subdomain probes are derived from the target hostname and cover common prefix, suffix and wildcard allowlist bugs, not every custom allowlist mistake.
- `--header` values are sent to the target as given; never paste secrets into shared reports or issues.

## Contributing

Issues and pull requests are welcome. For a bug report, include the command, the expected and actual output, and a minimal endpoint or fixture that reproduces it (never a live third-party site or real cookies). Run `python -m unittest discover -s tests` before opening a PR; `examples/lab_server.py` is the place to add a new misconfiguration case for tests and demos.

## License

MIT. See [LICENSE](LICENSE).
