"""Local deliberately misconfigured CORS lab server for demos and tests.

Binds to 127.0.0.1 only. Run it to try claustra or to regenerate the sample
report:

    python examples/lab_server.py --port 8899
    python -m claustra http://127.0.0.1:8899/reflect-cred --html report.html

Each endpoint mimics one CORS policy mistake. Do not copy these policies into
anything real.
"""

from __future__ import annotations

import argparse
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

TRUSTED_ORIGIN = "https://app.trusted.example"
LAB_HOST = "127.0.0.1"


class LabHandler(BaseHTTPRequestHandler):
    server_version = "claustra-lab/0.1"

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return

    def _origin(self) -> str:
        return self.headers.get("Origin", "")

    def _cors_headers(self, path: str, origin: str, method: str) -> dict[str, str]:
        headers: dict[str, str] = {"Vary": "Origin"}
        if path == "/reflect-cred":
            if origin:
                headers["Access-Control-Allow-Origin"] = origin
                headers["Access-Control-Allow-Credentials"] = "true"
        elif path == "/reflect":
            if origin:
                headers["Access-Control-Allow-Origin"] = origin
        elif path == "/wildcard":
            headers["Access-Control-Allow-Origin"] = "*"
        elif path == "/wildcard-cred":
            headers["Access-Control-Allow-Origin"] = "*"
            headers["Access-Control-Allow-Credentials"] = "true"
        elif path == "/null":
            if origin == "null":
                headers["Access-Control-Allow-Origin"] = "null"
                headers["Access-Control-Allow-Credentials"] = "true"
            else:
                headers["Access-Control-Allow-Origin"] = TRUSTED_ORIGIN
        elif path == "/lookalike":
            lookalikes = (
                f"https://{LAB_HOST}.evil.example",
                f"https://evil{LAB_HOST}",
            )
            if origin in lookalikes:
                headers["Access-Control-Allow-Origin"] = origin
                headers["Access-Control-Allow-Credentials"] = "true"
            else:
                headers["Access-Control-Allow-Origin"] = TRUSTED_ORIGIN
        elif path == "/subdomain-http":
            if origin == f"http://sub.{LAB_HOST}":
                headers["Access-Control-Allow-Origin"] = origin
                headers["Access-Control-Allow-Credentials"] = "true"
            else:
                headers["Access-Control-Allow-Origin"] = TRUSTED_ORIGIN
        elif path == "/subdomain":
            if origin == f"https://sub.{LAB_HOST}":
                headers["Access-Control-Allow-Origin"] = origin
            else:
                headers["Access-Control-Allow-Origin"] = TRUSTED_ORIGIN
        elif path == "/no-vary":
            if origin:
                headers.pop("Vary", None)
                headers["Access-Control-Allow-Origin"] = origin
                headers["Access-Control-Allow-Credentials"] = "true"
        elif path == "/preflight-echo":
            if method == "OPTIONS" and origin:
                headers["Access-Control-Allow-Origin"] = origin
                headers["Access-Control-Allow-Credentials"] = "true"
                headers["Access-Control-Allow-Methods"] = self.headers.get(
                    "Access-Control-Request-Method", "GET, PUT"
                )
                headers["Access-Control-Allow-Headers"] = self.headers.get(
                    "Access-Control-Request-Headers", "authorization"
                )
            else:
                headers["Access-Control-Allow-Origin"] = TRUSTED_ORIGIN
        elif path == "/secure":
            if origin == TRUSTED_ORIGIN:
                headers["Access-Control-Allow-Origin"] = origin
                headers["Access-Control-Allow-Credentials"] = "true"
        return headers

    def _respond(self, method: str) -> None:
        path = self.path.split("?", 1)[0]
        origin = self._origin()
        headers = self._cors_headers(path, origin, method)
        if path == "/" and method == "GET":
            body = (
                "<!doctype html><meta charset='utf-8'><title>claustra lab</title>"
                "<h1>claustra local lab</h1><ul>"
                + "".join(
                    f"<li><code>{name}</code></li>"
                    for name in (
                        "/reflect-cred",
                        "/reflect",
                        "/wildcard",
                        "/wildcard-cred",
                        "/null",
                        "/lookalike",
                        "/subdomain-http",
                        "/subdomain",
                        "/no-vary",
                        "/preflight-echo",
                        "/secure",
                    )
                )
                + "</ul><p>For local testing only. Do not copy these policies.</p>"
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if method == "OPTIONS":
            self.send_response(204)
            for name, value in headers.items():
                self.send_header(name, value)
            self.end_headers()
            return
        payload = json.dumps({"ok": True, "endpoint": path}).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        for name, value in headers.items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self) -> None:  # noqa: N802
        self._respond("GET")

    def do_OPTIONS(self) -> None:  # noqa: N802
        self._respond("OPTIONS")


def make_server(host: str = "127.0.0.1", port: int = 0) -> ThreadingHTTPServer:
    return ThreadingHTTPServer((host, port), LabHandler)


def main() -> int:
    parser = argparse.ArgumentParser(description="Local CORS misconfiguration lab server for claustra demos and tests.")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8899)
    args = parser.parse_args()
    server = make_server(args.host, args.port)
    host, port = server.server_address[:2]
    print(f"claustra lab listening on http://{host}:{port}/", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
