"""Minimal HTTP client that connects to a pinned address.

It performs no DNS lookups, ignores proxy variables and never follows
redirects, so a request cannot leave the :class:`~reconx.core.scope.Origin` it
was built for.
"""

from __future__ import annotations

import http.client
import socket
import ssl
import threading
from contextlib import suppress
from dataclasses import dataclass

from reconx.core.scope import Origin


@dataclass(frozen=True, slots=True)
class PinnedResponse:
    status: int
    headers: dict[str, str]
    body: bytes


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """TLS to the pinned address while sending the logical host name as SNI."""

    def __init__(self, origin: Origin, timeout: float) -> None:
        # Lab targets routinely use self-signed certificates. Nothing secret is
        # sent, and the address is already pinned, so no verification is done.
        self._lab_context = ssl.create_default_context()
        self._lab_context.check_hostname = False
        self._lab_context.verify_mode = ssl.CERT_NONE
        super().__init__(origin.address, origin.port, timeout=timeout, context=self._lab_context)
        self._server_name = origin.host if origin.is_virtual_host else None

    def connect(self) -> None:
        raw = socket.create_connection((self.host, self.port), self.timeout)
        try:
            self.sock = self._lab_context.wrap_socket(raw, server_hostname=self._server_name)
        except BaseException:
            raw.close()
            raise


def _abort(sock: socket.socket) -> None:
    with suppress(OSError):
        sock.shutdown(socket.SHUT_RDWR)


def fetch(
    origin: Origin, path: str, *, host_header: str | None = None, timeout: float = 6.0, max_bytes: int = 4096
) -> PinnedResponse:
    """GET one path. Raises OSError or http.client.HTTPException on failure."""

    conn: http.client.HTTPConnection
    if origin.scheme == "https":
        conn = _PinnedHTTPSConnection(origin, timeout)
    else:
        conn = http.client.HTTPConnection(origin.address, origin.port, timeout=timeout)
    watchdog: threading.Timer | None = None
    try:
        conn.connect()
        # The socket timeout restarts with every byte, so a server that drips
        # its response could hold us for hours without an overall limit.
        watchdog = threading.Timer(2 * timeout, _abort, (conn.sock,))
        watchdog.daemon = True
        watchdog.start()
        conn.request("GET", path, headers={
            "Host": host_header or origin.host_header,
            "User-Agent": "reconx-baseline/1.0",
            "Connection": "close",
        })
        response = conn.getresponse()
        return PinnedResponse(
            status=response.status,
            headers={key.lower(): value for key, value in response.getheaders()},
            body=response.read(max_bytes),
        )
    finally:
        if watchdog is not None:
            watchdog.cancel()
        conn.close()


def can_connect(origin: Origin, *, timeout: float = 5.0) -> bool:
    """Whether the pinned address accepts TCP connections on the origin's port."""

    try:
        socket.create_connection((origin.address, origin.port), timeout).close()
    except OSError:
        return False
    return True
