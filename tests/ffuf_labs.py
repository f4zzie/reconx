"""Labelled localhost sites for measuring FFUF classification.

Every lab knows which words are real (and with which status) and answers every
other word the way that kind of site answers nonexistent paths. The labs are
small and synthetic: they pin down behaviour, they do not estimate real-world
accuracy.
"""

from __future__ import annotations

import random
import ssl
import string
import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import unquote

Reply = tuple[int, bytes, str | None]  # status, body, Location
NONEXISTENT = 60


def noise(low: int, high: int) -> bytes:
    size = random.randint(low, high)
    return "".join(random.choice(string.ascii_lowercase + " ") for _ in range(size)).encode()


def nginx(title: str) -> bytes:
    """The page nginx generates; 404 and 301 pages are nearly the same size."""

    return (
        f"<html>\r\n<head><title>{title}</title></head>\r\n<body>\r\n<center><h1>{title}</h1></center>\r\n"
        "<hr><center>nginx/1.18.0</center>\r\n</body>\r\n</html>\r\n"
    ).encode()


def page(title: str, line: str, count: int) -> bytes:
    return f"<title>{title}</title>\n".encode() + f"<p>{line}</p>\n".encode() * count


ADMIN: Reply = (200, page("Admin", "real admin console here", 60), None)
API: Reply = (200, b'{"status":"ok","version":1}', None)
PRIVATE: Reply = (401, b"auth needed", None)
DIRECTORY: Callable[[str], Reply] = lambda word: (301, nginx("301 Moved Permanently"), f"/{word}/")  # noqa: E731
USUAL: dict[str, Reply] = {"admin": ADMIN, "api": API, "images": DIRECTORY("images"), "private": PRIVATE}


@dataclass
class Lab:
    name: str
    nonexistent: Callable[[str], Reply]
    real: dict[str, Reply] = field(default_factory=lambda: dict(USUAL))
    tls: bool = False


def _layout(title: str, main: str) -> bytes:
    menu = "".join(f'<li><a href="/m{i}">menu entry {i}</a></li>\n' for i in range(30))
    return f'<title>{title}</title>\n<ul class="nav">{menu}</ul>\n<main><h1>{main}</h1></main>\n'.encode()


def _varying(title: str) -> Callable[[str], Reply]:
    def reply(_word: str) -> Reply:
        lines = b"".join(noise(5, 60) + b"\n" for _ in range(random.randint(3, 30)))
        return 200, f"<title>{title}</title>\n".encode() + lines, None
    return reply


LABS = {lab.name: lab for lab in [
    Lab("plain_404", lambda _w: (404, nginx("404 Not Found"), None)),
    Lab("static_wildcard", lambda _w: (200, page("Not found", "sorry nothing here", 20), None)),
    Lab("dynamic_wildcard", lambda w: (
        200, b"<title>Page not found</title>\n<p>No page " + w.encode() + b" " + noise(300, 420) + b"</p>\n", None)),
    Lab("reflected_path", lambda w: (200, _layout("Shop", f"We could not find {w} in the shop"), None)),
    Lab("large_wildcard", lambda _w: (
        200, b"<title>Page not found</title>\n" + b"<div>menu item</div>\n" * 430 + noise(10, 400), None)),
    Lab("redirect_to_login", lambda w: (302, b"", f"/login?next=/{w}")),
    Lab("redirect_nginx_body", lambda _w: (302, nginx("302 Found"), "/login"), real={
        **USUAL, "dash": (302, nginx("302 Found"), "/dashboard/start")}),
    Lab("wildcard_403", lambda _w: (403, b"<title>Blocked</title>ref " + noise(20, 300), None), real={
        **USUAL, "secret": (403, page("Staff only", "ask your manager for access", 3), None)}),
    Lab("static_403", lambda _w: (403, nginx("403 Forbidden"), None), real={
        **USUAL, "secret": (403, page("Staff only", "ask your manager for access", 3), None)}),
    Lab("wildcard_401", lambda _w: (401, page("Sign in", "credentials required", 4), None), real={
        "admin": ADMIN, "vault": (401, b'{"error":"token expired","realm":"vault"}', None)}),
    # The original audit lab: only the title is constant.
    Lab("varying_soft_404", _varying("Page not found"), real={
        "admin": ADMIN, "docs": (200, page("Docs", "doc page", 140), None), "health": API}),
    # The original shared-title lab: every page, real or not, has one title.
    Lab("shared_title", _varying("Acme"), real={
        "admin": (200, page("Acme", "real admin console", 90), None),
        "docs": (200, b"<title>Acme</title>\n" + b"<li>doc page</li>\n" * 140, None)}),
    # Same title and layout everywhere; only the main text tells pages apart.
    Lab("shared_layout", lambda _w: (200, _layout("Acme", "Nothing to see at this address"), None), real={
        "users": (200, _layout("Acme", "Users"), None),
        "reports": (200, _layout("Acme", "Quarterly reports and exports"), None)}),
    Lab("auth_redirects", lambda _w: (404, nginx("404 Not Found"), None), real={
        **USUAL, "account": (302, b"", "/login?next=/account"), "orders": (302, b"", "/login?next=/orders")}),
    Lab("https_self_signed", lambda _w: (200, page("Not found", "sorry nothing here", 20), None), tls=True),
]}


class LabSite:
    """A running lab."""

    def __init__(self, lab: Lab, tls_context: ssl.SSLContext | None = None) -> None:
        self.lab = lab
        site = self
        self.hits: list[str] = []

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args: object) -> None:
                pass

            def do_GET(self) -> None:
                word = unquote(self.path.strip("/"))
                site.hits.append(word)
                status, body, location = lab.real.get(word) or lab.nonexistent(word)
                self.send_response(status)
                if location is not None:
                    self.send_header("Location", location)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        class Server(ThreadingHTTPServer):
            daemon_threads = True
            request_queue_size = 128

            def handle_error(self, request: Any, client_address: Any) -> None:
                pass  # ffuf drops connections during calibration

        self.server = Server(("127.0.0.1", 0), Handler)
        if tls_context is not None:
            self.server.socket = tls_context.wrap_socket(self.server.socket, server_side=True)
        self.port = int(self.server.server_address[1])
        threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


def lab_words(lab: Lab, rng: random.Random) -> list[str]:
    words = [f"nx{rng.randrange(10**rng.randint(3, 9))}" for _ in range(NONEXISTENT)]
    return [*dict.fromkeys(words), *lab.real]


@dataclass
class Score:
    """Outcome of one lab. Both error types are kept apart on purpose."""

    lab: str
    auto_calibrate: bool
    labels: dict[str, str]  # word -> classification, for results ffuf reported
    confidence: dict[str, float]
    false_positives: list[str]  # nonexistent, but accepted as an endpoint
    confident_false_positives: list[str]  # the subset not marked inconclusive
    suppressed_real: list[str]  # real, but rejected by ReconX
    hidden_by_ffuf: list[str]  # real, but removed by ffuf's own -ac filter

    def row(self) -> str:
        return (
            f"{self.lab:20} ac={'on ' if self.auto_calibrate else 'off'} FP={len(self.false_positives):2} "
            f"(confident {len(self.confident_false_positives):2}) FN={self.suppressed_real} "
            f"ffuf-ac-FN={self.hidden_by_ffuf}"
        )


def score(lab: Lab, auto_calibrate: bool, classified: list[Any]) -> Score:
    labels = {c.fuzz_value: c.classification for c in classified}
    accepted = {c.fuzz_value for c in classified if c.is_endpoint_worthy}
    wrong = sorted(accepted - set(lab.real))
    return Score(
        lab=lab.name, auto_calibrate=auto_calibrate, labels=labels,
        confidence={c.fuzz_value: c.confidence for c in classified},
        false_positives=wrong,
        confident_false_positives=[w for w in wrong if labels[w] != "inconclusive"],
        suppressed_real=sorted(w for w in lab.real if w in labels and w not in accepted),
        hidden_by_ffuf=sorted(w for w in lab.real if w not in labels),
    )
