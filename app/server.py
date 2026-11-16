"""A two-route WSGI service, served by waitress.

Standard library only apart from the server. Binds to loopback unless HOST
says otherwise; the Dockerfile sets HOST=0.0.0.0 because a container has to
listen on its own network interface.
"""

from __future__ import annotations

import json
import os
from collections.abc import Callable, Iterable

SERVICE = "secure-pipeline-demo"


def _respond(start_response: Callable, status: str, body: dict) -> Iterable[bytes]:
    payload = json.dumps(body).encode("utf-8")
    start_response(
        status,
        [
            ("Content-Type", "application/json"),
            ("Content-Length", str(len(payload))),
            ("X-Content-Type-Options", "nosniff"),
            ("Cache-Control", "no-store"),
        ],
    )
    return [payload]


def application(environ: dict, start_response: Callable) -> Iterable[bytes]:
    method = environ.get("REQUEST_METHOD", "GET")
    path = environ.get("PATH_INFO", "/")
    if method != "GET":
        return _respond(start_response, "405 Method Not Allowed", {"error": "only GET is supported"})
    if path == "/healthz":
        return _respond(start_response, "200 OK", {"status": "ok"})
    if path == "/":
        return _respond(start_response, "200 OK", {"service": SERVICE, "routes": ["/", "/healthz"]})
    return _respond(start_response, "404 Not Found", {"error": "not found"})


def main() -> None:
    from waitress import serve

    serve(application, host=os.environ.get("HOST", "127.0.0.1"), port=int(os.environ.get("PORT", "8080")))


if __name__ == "__main__":
    main()
