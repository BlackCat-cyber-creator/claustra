"""CORS policy probing and finding classification (stdlib only)."""

from __future__ import annotations

import http.client
import ssl
from dataclasses import asdict, dataclass, field
from urllib.parse import urlsplit

from . import __version__

SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3}
USER_AGENT = f"claustra/{__version__}"

ARBITRARY_ORIGINS = ("https://evil.example", "http://evil.example")

REFS_CORS = [
    "https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CORS",
    "https://fetch.spec.whatwg.org/#http-cors-protocol",
]
REFS_ACAO = [
    "https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Access-Control-Allow-Origin",
]
REFS_ACAC = [
    "https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Access-Control-Allow-Credentials",
]
REFS_WSTG = [
    "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/11-Client-side_Testing/11-Testing_Cross_Origin_Resource_Sharing",
]

FIXES = {
    "reflect_credentials": (
        "Stop echoing the request Origin. Allowlist exact origins in server config, for example "
        "`Access-Control-Allow-Origin: https://app.example.com`, and send `Vary: Origin`. "
        "If the endpoint does not need credentials, remove `Access-Control-Allow-Credentials: true`."
    ),
    "reflect_any": (
        "Replace reflection with an exact allowlist of trusted origins. Only enable CORS on "
        "endpoints that need it."
    ),
    "wildcard_credentials": (
        "Do not combine `Access-Control-Allow-Origin: *` with "
        "`Access-Control-Allow-Credentials: true`. Browsers reject this pair, but it signals a "
        "broken policy. Use an explicit allowlist and `Vary: Origin`."
    ),
    "null_origin": (
        "Reject the `null` origin. Allowlist exact origins instead of checking for a trusted "
        "value; sandboxed iframes and data: URLs send `Origin: null`."
    ),
    "lookalike_origin": (
        "Match origins against an exact allowlist, or parse the URL and compare scheme, host and "
        "port. String prefixes, suffixes and substring checks accept attacker domains."
    ),
    "insecure_subdomain": (
        "Do not trust `http://` origins from an HTTPS app. Allowlist exact HTTPS origins, or "
        "terminate TLS on every trusted subdomain."
    ),
    "any_subdomain": (
        "Trusting every subdomain lets an XSS or dangling subdomain read responses. Allowlist "
        "exact origins or named subdomains."
    ),
    "http_origin_trusted": (
        "Reject `http://` origins on HTTPS endpoints. Allowlist exact `https://` origins and "
        "redirect HTTP to HTTPS."
    ),
    "vary_origin_missing": (
        "Add `Vary: Origin` whenever `Access-Control-Allow-Origin` changes per request, so shared "
        "caches do not serve one origin's header to another origin."
    ),
    "preflight_reflection": (
        "Only reflect an allowed origin in preflight responses. Restrict "
        "`Access-Control-Allow-Methods` and `Access-Control-Allow-Headers` to what the app uses."
    ),
    "wildcard_public": (
        "No action needed if the endpoint is meant to be public and never uses cookies or HTTP "
        "auth. Keep credentials off endpoints that return `Access-Control-Allow-Origin: *`."
    ),
    "custom_origin_reflected": (
        "Confirm the policy is intentional. If this origin is not meant to be trusted, switch to "
        "an exact allowlist."
    ),
}


@dataclass
class Finding:
    check: str
    title: str
    severity: str
    target: str
    origin: str | None
    detail: str
    fix: str
    evidence: dict = field(default_factory=dict)
    references: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class TargetResult:
    url: str
    reachable: bool
    status: int | None = None
    error: str | None = None
    probes: int = 0
    findings: list[Finding] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "url": self.url,
            "reachable": self.reachable,
            "status": self.status,
            "error": self.error,
            "probes": self.probes,
            "findings": [f.to_dict() for f in self.findings],
        }


@dataclass
class HttpResult:
    status: int | None
    headers: list[tuple[str, str]]
    error: str | None = None


def normalize_url(url: str) -> str:
    url = url.strip()
    if not url:
        raise ValueError("empty target URL")
    if "://" not in url:
        url = "https://" + url
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https"):
        raise ValueError(f"unsupported scheme: {parts.scheme}")
    if not parts.hostname:
        raise ValueError(f"missing host: {url}")
    return url


def fetch(method: str, url: str, headers: dict[str, str], timeout: float) -> HttpResult:
    parts = urlsplit(url)
    host = parts.hostname or ""
    port = parts.port or (443 if parts.scheme == "https" else 80)
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    request_headers = {"User-Agent": USER_AGENT, "Accept": "*/*"}
    request_headers.update(headers)
    conn: http.client.HTTPConnection | None = None
    try:
        if parts.scheme == "https":
            context = ssl.create_default_context()
            conn = http.client.HTTPSConnection(host, port, timeout=timeout, context=context)
        else:
            conn = http.client.HTTPConnection(host, port, timeout=timeout)
        conn.request(method, path, headers=request_headers)
        response = conn.getresponse()
        raw_headers: list[tuple[str, str]] = []
        for name, value in response.getheaders():
            raw_headers.append((name.lower(), value))
        try:
            response.read(4096)
        except Exception:  # noqa: BLE001 - body is irrelevant, headers are enough
            pass
        return HttpResult(status=response.status, headers=raw_headers)
    except (OSError, http.client.HTTPException, ssl.SSLError) as exc:
        return HttpResult(status=None, headers=[], error=f"{type(exc).__name__}: {exc}")
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:  # noqa: BLE001
                pass


def header_values(headers: list[tuple[str, str]], name: str) -> list[str]:
    return [value.strip() for key, value in headers if key == name]


def analyze_response(headers: list[tuple[str, str]], origin: str) -> dict:
    acao_values = header_values(headers, "access-control-allow-origin")
    acac_values = [v.lower() for v in header_values(headers, "access-control-allow-credentials")]
    vary_values = header_values(headers, "vary")
    vary_tokens = [token.strip().lower() for value in vary_values for token in value.split(",")]
    acao = acao_values[0] if len(acao_values) == 1 else None
    return {
        "acao_values": acao_values,
        "acao": acao,
        "acac": "true" in acac_values,
        "vary_origin": "origin" in vary_tokens,
        "reflected": acao is not None and acao == origin,
    }


def build_origins(url: str, extra_origins: list[str] | None = None) -> list[tuple[str, str]]:
    """Return (kind, origin) probes for a target URL."""
    parts = urlsplit(url)
    hostname = (parts.hostname or "").lower()
    probes: list[tuple[str, str]] = [
        ("arbitrary_https", ARBITRARY_ORIGINS[0]),
        ("arbitrary_http", ARBITRARY_ORIGINS[1]),
        ("null", "null"),
        ("lookalike_prefix", f"https://{hostname}.evil.example"),
        ("lookalike_suffix", f"https://evil{hostname}"),
        ("subdomain_https", f"https://sub.{hostname}"),
        ("subdomain_http", f"http://sub.{hostname}"),
    ]
    if parts.scheme == "https":
        port = f":{parts.port}" if parts.port else ""
        probes.append(("scheme_downgrade", f"http://{hostname}{port}"))
    for extra in extra_origins or []:
        origin = extra.strip()
        if origin and origin != "null" and "://" in origin:
            probes.append(("custom", origin.rstrip("/")))
    seen: set[str] = set()
    unique: list[tuple[str, str]] = []
    for kind, origin in probes:
        if origin not in seen:
            seen.add(origin)
            unique.append((kind, origin))
    return unique


def _evidence(method: str, origin: str, result: HttpResult, extra_headers: dict[str, str] | None = None) -> dict:
    request_headers = {"Origin": origin}
    if extra_headers:
        request_headers.update(extra_headers)
    wanted = (
        "access-control-allow-origin",
        "access-control-allow-credentials",
        "access-control-allow-methods",
        "access-control-allow-headers",
        "vary",
    )
    response_headers = {
        name: [value for key, value in result.headers if key == name] for name in wanted
    }
    return {
        "request": {"method": method, "origin": origin, "headers": request_headers},
        "status": result.status,
        "response_headers": response_headers,
    }


def _finding(
    check: str,
    title: str,
    severity: str,
    target: str,
    origin: str | None,
    detail: str,
    evidence: dict,
    references: list[str] | None = None,
) -> Finding:
    return Finding(
        check=check,
        title=title,
        severity=severity,
        target=target,
        origin=origin,
        detail=detail,
        fix=FIXES[check],
        evidence=evidence,
        references=list(references or REFS_CORS),
    )


def _severity_counts(findings: list[Finding]) -> dict[str, int]:
    counts = {name: 0 for name in ("high", "medium", "low", "info")}
    for finding in findings:
        counts[finding.severity] = counts.get(finding.severity, 0) + 1
    return counts


def analyze_target(
    url: str,
    *,
    timeout: float = 5.0,
    extra_origins: list[str] | None = None,
    headers: dict[str, str] | None = None,
    preflight: bool = True,
) -> TargetResult:
    target = normalize_url(url)
    result = TargetResult(url=target, reachable=False)
    base_headers = dict(headers or {})
    probes = build_origins(target, extra_origins)
    findings: list[Finding] = []
    vary_reported = False

    def get_probe(origin: str) -> HttpResult:
        result.probes += 1
        probe_headers = dict(base_headers)
        probe_headers["Origin"] = origin
        return fetch("GET", target, probe_headers, timeout)

    # First pass: arbitrary origins decide whether the endpoint reflects any origin.
    arbitrary_hits: list[tuple[str, str, HttpResult, dict]] = []
    wildcard_hit: tuple[str, HttpResult, dict] | None = None
    arbitrary_response: HttpResult | None = None
    for kind, origin in probes:
        if kind not in ("arbitrary_https", "arbitrary_http"):
            continue
        response = get_probe(origin)
        if response.error:
            result.error = response.error
            return result
        if arbitrary_response is None:
            arbitrary_response = response
            result.reachable = True
            result.status = response.status
        info = analyze_response(response.headers, origin)
        if info["reflected"]:
            arbitrary_hits.append((kind, origin, response, info))
        if info["acao"] == "*" and wildcard_hit is None:
            wildcard_hit = (origin, response, info)

    if arbitrary_response is None:
        result.error = "no request was sent"
        return result

    if arbitrary_hits:
        kind, origin, response, info = arbitrary_hits[0]
        check = "reflect_credentials" if info["acac"] else "reflect_any"
        severity = "high" if info["acac"] else "medium"
        title = (
            "Arbitrary origin reflected with credentials"
            if info["acac"]
            else "Arbitrary origin reflected without credentials"
        )
        detail = (
            "The server echoed the request Origin in Access-Control-Allow-Origin. "
            + (
                "Because Access-Control-Allow-Credentials is true, any website can make "
                "credentialed cross-origin requests and read the response."
                if info["acac"]
                else "Any website can read responses from this endpoint. Without credentials the "
                "impact depends on whether the response contains data the attacker cannot already "
                "fetch."
            )
        )
        findings.append(
            _finding(
                check, title, severity, target, origin, detail, _evidence("GET", origin, response),
                REFS_CORS + REFS_ACAO + REFS_ACAC if info["acac"] else REFS_CORS + REFS_ACAO,
            )
        )
        if not info["vary_origin"]:
            vary_reported = True
            findings.append(
                _finding(
                    "vary_origin_missing",
                    "Reflected Origin response lacks Vary: Origin",
                    "low",
                    target,
                    origin,
                    "Access-Control-Allow-Origin is generated per request, but the response has no "
                    "`Vary: Origin` header. A shared cache can store one origin's response and serve "
                    "it to another origin.",
                    _evidence("GET", origin, response),
                    REFS_CORS + REFS_WSTG,
                )
            )
    else:
        if wildcard_hit is not None:
            origin, response, info = wildcard_hit
            if info["acac"]:
                findings.append(
                    _finding(
                        "wildcard_credentials",
                        "Wildcard origin combined with credentials",
                        "medium",
                        target,
                        origin,
                        "The server sends `Access-Control-Allow-Origin: *` together with "
                        "`Access-Control-Allow-Credentials: true`. Browsers reject this pair, so the "
                        "endpoint is broken for credentialed CORS and the policy is unsafe on paper.",
                        _evidence("GET", origin, response),
                        REFS_CORS + REFS_ACAO + REFS_ACAC,
                    )
                )
            else:
                findings.append(
                    _finding(
                        "wildcard_public",
                        "Wildcard origin without credentials (public read access)",
                        "info",
                        target,
                        origin,
                        "The server sends `Access-Control-Allow-Origin: *` without credentials. Any "
                        "site can read responses that do not use cookies or HTTP auth. This is normal "
                        "for public APIs and informational here.",
                        _evidence("GET", origin, response),
                        REFS_ACAO,
                    )
                )

        # Second pass: targeted trust mistakes, skipped under blanket reflection.
        matched: dict[str, list[tuple[str, HttpResult, dict]]] = {}
        for kind, origin in probes:
            if kind in ("arbitrary_https", "arbitrary_http"):
                continue
            response = get_probe(origin)
            if response.error:
                continue
            info = analyze_response(response.headers, origin)
            if not info["reflected"]:
                continue
            matched.setdefault(kind, []).append((origin, response, info))
            if not info["vary_origin"] and not vary_reported:
                vary_reported = True
                findings.append(
                    _finding(
                        "vary_origin_missing",
                        "Reflected Origin response lacks Vary: Origin",
                        "low",
                        target,
                        origin,
                        "Access-Control-Allow-Origin is generated per request, but the response has no "
                        "`Vary: Origin` header. A shared cache can store one origin's response and serve "
                        "it to another origin.",
                        _evidence("GET", origin, response),
                        REFS_CORS + REFS_WSTG,
                    )
                )

        def emit(
            kinds: tuple[str, ...],
            check_base: str,
            title_base: str,
            base_severity: str,
            creds_severity: str,
            detail: str,
            references: list[str],
        ) -> None:
            hits: list[tuple[str, HttpResult, dict]] = []
            for kind in kinds:
                hits.extend(matched.get(kind, []))
            if not hits:
                return
            with_creds = any(info["acac"] for _, _, info in hits)
            severity = creds_severity if with_creds else base_severity
            title = title_base + (" with credentials" if with_creds else " without credentials")
            check = check_base + ("_credentials" if with_creds else "")
            if check not in FIXES:
                check = check_base
            origin, response, info = hits[0]
            evidence = _evidence("GET", origin, response)
            if len(hits) > 1:
                evidence["origins"] = [item[0] for item in hits]
            findings.append(
                _finding(check, title, severity, target, origin, detail, evidence, references)
            )

        emit(
            ("null",),
            "null_origin",
            "Null origin trusted",
            "medium",
            "high",
            "The server accepts `Origin: null` in Access-Control-Allow-Origin. Sandboxed iframes "
            "and data: URLs send a null origin, so any page that can run in those contexts can read "
            "responses under this policy.",
            REFS_CORS + REFS_ACAO + REFS_WSTG,
        )
        emit(
            ("lookalike_prefix", "lookalike_suffix"),
            "lookalike_origin",
            "Look-alike origin trusted",
            "medium",
            "high",
            "An origin that only resembles the target host was reflected in "
            "Access-Control-Allow-Origin. Prefix, suffix or substring checks accept domains an "
            "attacker can register.",
            REFS_CORS + REFS_ACAO + REFS_WSTG,
        )
        emit(
            ("subdomain_http",),
            "insecure_subdomain",
            "Insecure HTTP subdomain origin trusted",
            "low",
            "medium",
            "An `http://` subdomain origin was reflected in Access-Control-Allow-Origin. Any "
            "network attacker or compromised subdomain page can use it.",
            REFS_CORS + REFS_ACAO + REFS_WSTG,
        )
        emit(
            ("subdomain_https",),
            "any_subdomain",
            "Any subdomain origin trusted",
            "low",
            "medium",
            "An arbitrary subdomain origin was reflected in Access-Control-Allow-Origin. Any XSS "
            "or dangling record on a subdomain can read this endpoint.",
            REFS_CORS + REFS_ACAO + REFS_WSTG,
        )
        emit(
            ("scheme_downgrade",),
            "http_origin_trusted",
            "HTTP origin trusted by an HTTPS target",
            "medium",
            "high",
            "The `http://` version of the host was reflected in Access-Control-Allow-Origin while "
            "the target uses HTTPS. A network attacker who serves the HTTP origin can read "
            "responses.",
            REFS_CORS + REFS_ACAO + REFS_WSTG,
        )
        if matched.get("custom"):
            origin, response, info = matched["custom"][0]
            findings.append(
                _finding(
                    "custom_origin_reflected",
                    "User-supplied origin was reflected",
                    "info",
                    target,
                    origin,
                    "A `--origin` value you supplied was reflected in Access-Control-Allow-Origin "
                    f"(credentials: {'true' if info['acac'] else 'false'}).",
                    _evidence("GET", origin, response),
                    REFS_ACAO,
                )
            )

    # Preflight probe with an arbitrary origin.
    if preflight:
        origin = ARBITRARY_ORIGINS[0]
        preflight_headers = dict(base_headers)
        preflight_headers.update(
            {
                "Origin": origin,
                "Access-Control-Request-Method": "PUT",
                "Access-Control-Request-Headers": "authorization, x-claustra-test",
            }
        )
        result.probes += 1
        response = fetch("OPTIONS", target, preflight_headers, timeout)
        if not response.error:
            info = analyze_response(response.headers, origin)
            methods = header_values(response.headers, "access-control-allow-methods")
            allow_headers = header_values(response.headers, "access-control-allow-headers")
            method_tokens = {t.strip().lower() for v in methods for t in v.split(",")}
            header_tokens = {t.strip().lower() for v in allow_headers for t in v.split(",")}
            allows_put = "put" in method_tokens or "*" in method_tokens
            allows_headers = bool({"authorization", "x-claustra-test", "*"} & header_tokens)
            if info["reflected"] and (allows_put or allows_headers or not arbitrary_hits):
                if info["acac"] and (allows_put or allows_headers):
                    severity = "high"
                elif info["acac"] or allows_put or allows_headers:
                    severity = "medium"
                else:
                    severity = "low"
                extra = {
                    "Access-Control-Request-Method": "PUT",
                    "Access-Control-Request-Headers": "authorization, x-claustra-test",
                }
                detail = (
                    "The OPTIONS preflight response echoed the arbitrary origin"
                    + (" with credentials" if info["acac"] else "")
                    + f". Allowed methods: {', '.join(methods) or 'none'}. Allowed headers: "
                    f"{', '.join(allow_headers) or 'none'}."
                )
                findings.append(
                    _finding(
                        "preflight_reflection",
                        "Preflight reflects arbitrary origin" + (" with credentials" if info["acac"] else ""),
                        severity,
                        target,
                        origin,
                        detail,
                        _evidence("OPTIONS", origin, response, extra),
                        REFS_CORS + REFS_ACAC + REFS_WSTG,
                    )
                )
            elif info["acao"] == "*" and info["acac"] and not wildcard_hit:
                findings.append(
                    _finding(
                        "wildcard_credentials",
                        "Wildcard origin combined with credentials",
                        "medium",
                        target,
                        origin,
                        "The OPTIONS preflight sends `Access-Control-Allow-Origin: *` with "
                        "`Access-Control-Allow-Credentials: true`.",
                        _evidence("OPTIONS", origin, response),
                        REFS_CORS + REFS_ACAC,
                    )
                )

    findings.sort(key=lambda f: (-SEVERITY_ORDER.get(f.severity, 0), f.check, f.origin or ""))
    result.findings = findings
    return result


def scan(
    urls: list[str],
    *,
    timeout: float = 5.0,
    extra_origins: list[str] | None = None,
    headers: dict[str, str] | None = None,
    preflight: bool = True,
) -> list[TargetResult]:
    results: list[TargetResult] = []
    for url in urls:
        try:
            results.append(
                analyze_target(
                    url,
                    timeout=timeout,
                    extra_origins=extra_origins,
                    headers=headers,
                    preflight=preflight,
                )
            )
        except ValueError as exc:
            results.append(TargetResult(url=url, reachable=False, error=str(exc)))
    return results


def summarize(results: list[TargetResult]) -> dict:
    counts = {"high": 0, "medium": 0, "low": 0, "info": 0}
    for result in results:
        for finding in result.findings:
            counts[finding.severity] = counts.get(finding.severity, 0) + 1
    counts["targets"] = len(results)
    counts["reachable"] = sum(1 for r in results if r.reachable)
    counts["errors"] = sum(1 for r in results if r.error)
    return counts


def build_json_report(results: list[TargetResult], generated_at: str, version: str) -> dict:
    return {
        "tool": "claustra",
        "version": version,
        "generated_at": generated_at,
        "summary": summarize(results),
        "targets": [r.to_dict() for r in results],
    }
