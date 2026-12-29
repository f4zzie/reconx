"""Shared fixtures: hermetic PATH, localhost HTTP lab servers and stub tools."""

from __future__ import annotations

import os
import sys
import threading
from collections.abc import Callable, Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest


@pytest.fixture(autouse=True)
def hermetic_path(tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Hide installed scanners so no test can launch a real scan by accident.

    Returns the (empty) directory on PATH; ``install_stub`` adds executables to it.
    """

    stub_dir = tmp_path_factory.mktemp("bin")
    monkeypatch.setenv("REAL_PATH", os.environ.get("PATH", ""))
    monkeypatch.setenv("PATH", str(stub_dir))
    return stub_dir


@pytest.fixture
def install_stub(hermetic_path: Path) -> Callable[[str, str], Path]:
    """Install a Python-source stub executable under the given tool name."""

    def _install(name: str, source: str) -> Path:
        path = hermetic_path / name
        path.write_text(f"#!{sys.executable}\n{source}", encoding="utf-8")
        path.chmod(0o755)
        return path

    return _install


class LabServer:
    """Localhost HTTP server recording every request as (Host header, path)."""

    def __init__(self, address: str = "127.0.0.1", port: int = 0) -> None:
        self.hits: list[tuple[str, str]] = []
        # Host header (without port) -> path -> (status, body, Location or None)
        self.sites: dict[str, dict[str, tuple[int, bytes, str | None]]] = {}
        self.default: tuple[int, bytes, str | None] = (404, b"<title>404 Not Found</title>nope\n", None)
        lab = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args: object) -> None:
                pass

            def do_GET(self) -> None:
                host = self.headers.get("Host", "")
                lab.hits.append((host, self.path))
                site = lab.sites.get(host.split(":")[0], lab.sites.get("*", {}))
                status, body, location = site.get(self.path, site.get("*", lab.default))
                self.send_response(status)
                if location:
                    self.send_header("Location", location)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self._server = ThreadingHTTPServer((address, port), Handler)
        self._server.daemon_threads = True
        self.address = address
        self.port = int(self._server.server_address[1])
        self._thread = threading.Thread(target=self._server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        self._thread.start()

    @property
    def hosts_seen(self) -> set[str]:
        return {host.split(":")[0] for host, _ in self.hits}

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()


@pytest.fixture
def lab() -> Iterator[Callable[..., LabServer]]:
    """Factory for lab servers. 127.0.0.2 stands in for an out-of-scope host."""

    servers: list[LabServer] = []

    def _make(address: str = "127.0.0.1", port: int = 0) -> LabServer:
        server = LabServer(address, port)
        servers.append(server)
        return server

    yield _make
    for server in servers:
        server.close()


# Behaves like ffuf for the options ReconX uses: it really sends the requests,
# honours -H/-r, and writes ffuf-shaped JSON to -o.
STUB_FFUF = r'''
import http.client, json, sys
from urllib.parse import urlsplit
args = sys.argv[1:]
opt = lambda name, default=None: args[args.index(name) + 1] if name in args else default
headers = dict(h.split(": ", 1) for i, h in enumerate(args) if i and args[i - 1] == "-H")
codes = {int(c) for c in opt("-mc", "200").split(",")}
results = []
for word in open(opt("-w")).read().split():
    url = opt("-u").replace("FUZZ", word)
    sent = {k: v.replace("FUZZ", word) for k, v in headers.items()}
    for _ in range(5):
        parts = urlsplit(url)
        conn = http.client.HTTPConnection(parts.hostname, parts.port or 80, timeout=3)
        conn.request("GET", parts.path or "/", headers=sent)
        resp = conn.getresponse()
        body = resp.read().decode()
        location = resp.getheader("Location") or ""
        conn.close()
        if location.startswith("http") and "-r" in args:
            url, sent = location, {}
            continue
        break
    if resp.status in codes:
        results.append({
            "input": {"FFUFHASH": "x", "FUZZ": word}, "position": len(results) + 1, "status": resp.status,
            "length": len(body), "words": len(body.split(" ")), "lines": len(body.split("\n")),
            "content-type": "text/html", "redirectlocation": location, "scraper": {}, "duration": 1,
            "resultfile": "", "url": url, "host": sent.get("Host", urlsplit(url).netloc)})
        print(f"{word} [Status: {resp.status}, Size: {len(body)}]", flush=True)
json.dump({"commandline": " ".join(args), "time": "t", "results": results, "config": {}}, open(opt("-o"), "w"))
'''


@pytest.fixture
def stub_ffuf(install_stub: Callable[[str, str], Path]) -> Path:
    return install_stub("ffuf", STUB_FFUF)


@pytest.fixture
def wordlist(tmp_path: Path) -> str:
    path = tmp_path / "words.txt"
    path.write_text("admin\nmissing\n", encoding="utf-8")
    return str(path)
