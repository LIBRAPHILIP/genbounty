"""Small HTTP client used by the web detectors. Private hosts are refused."""

from __future__ import annotations

import ipaddress
import socket
from dataclasses import dataclass
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import Request, urlopen


@dataclass
class HttpResponse:
    url: str
    status: int
    headers: dict
    body: str
    error: str = ""


class HttpClient:
    def __init__(self, timeout: float = 10, max_bytes: int = 200_000):
        self.timeout = timeout
        self.max_bytes = max_bytes

    def get(self, url: str) -> HttpResponse:
        _reject_private(url)
        request = Request(
            url,
            headers={
                "User-Agent": "GenBountyScanner/1.0",
                "Accept": "text/html,application/json;q=0.9,*/*;q=0.8",
            },
            method="GET",
        )
        try:
            with urlopen(request, timeout=self.timeout) as response:
                raw = response.read(self.max_bytes + 1)
                truncated = raw[: self.max_bytes]
                return HttpResponse(
                    url=response.geturl(),
                    status=getattr(response, "status", 200) or 200,
                    headers={key.lower(): value for key, value in response.headers.items()},
                    body=truncated.decode("utf-8", errors="replace"),
                )
        except HTTPError as exc:
            body = ""
            try:
                body = exc.read(self.max_bytes).decode("utf-8", errors="replace")
            except Exception:
                body = ""
            return HttpResponse(url, exc.code or 0, {k.lower(): v for k, v in (exc.headers.items() if exc.headers else [])}, body, "")
        except URLError as exc:
            return HttpResponse(url, 0, {}, "", str(exc.reason)[:200])
        except Exception as exc:
            return HttpResponse(url, 0, {}, "", type(exc).__name__ + ": " + str(exc)[:200])


def _reject_private(url: str) -> None:
    parsed = urlparse(url)
    if parsed.scheme != "https":
        raise ValueError("only https targets are scanned")
    host = parsed.hostname or ""
    if host in ("localhost",) or host.endswith(".local"):
        raise ValueError("private host refused")
    try:
        infos = socket.getaddrinfo(host, parsed.port or 443)
    except socket.gaierror as exc:
        raise ValueError("dns failed") from exc
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
            raise ValueError("private address refused")
