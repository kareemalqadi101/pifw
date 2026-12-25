"""Download one web page for the live-scan app (standard library only).

The page is data: nothing in it is executed, and only the document itself is requested (no scripts, images or styles).
A web page must not be able to steer this tool into the user's own network, so only http(s) addresses on the public
internet are opened, and every redirect is checked again:

* the host name is resolved and refused if any address is not public (loopback, private, link-local, ...);
* on a direct connection the address actually connected to is checked too, before the request is sent, so a name
  that changes between the two look-ups (DNS rebinding) does not help. Behind an HTTP proxy the proxy connects, so only
  the first check applies.

Size, time and the number of redirects are bounded. A page over the limit is refused, never cut: scanning half a page
and calling it clean would be wrong.
"""
from __future__ import annotations

import contextlib
import http.client
import ipaddress
import re
import socket
import time
import urllib.error
import urllib.request
import zlib
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote, urljoin, urlsplit, urlunsplit

MAX_PAGE = 3 * 1024 * 1024
MAX_REDIRECTS = 5
TIMEOUT = 10.0        # one network operation
DEADLINE = 25.0       # the whole download
HEADERS = {"User-Agent": "Mozilla/5.0 (compatible; pifw)", "Accept": "text/html,application/xhtml+xml,text/*;q=0.8",
           "Accept-Encoding": "identity"}
_META_CHARSET = re.compile(rb"<meta[^>]{0,200}?charset\s*=\s*[\"']?\s*([\w-]+)", re.I)


class FetchError(ValueError):
    """The page could not be downloaded; the message is meant for the user."""


@dataclass
class Page:
    """A downloaded page: final ``url`` after redirects, decoded ``content``, ``kind`` is ``html`` or ``text``."""

    url: str
    content: str
    kind: str


def clean_url(url: str) -> str:
    """Normalize what a person pastes: add ``https://``, encode non-ASCII hosts and paths, drop the fragment."""
    url = url.strip()
    if not re.match(r"[a-z][a-z0-9+.-]*://", url, re.I):
        url = "https://" + url
    try:
        p = urlsplit(url)
        host, port = p.hostname or "", p.port
        host = host if ":" in host else host.encode("idna").decode("ascii")
    except ValueError as e:                 # UnicodeError is a ValueError
        raise FetchError("that is not a valid web address") from e
    if p.scheme not in ("http", "https"):
        raise FetchError(f"only http and https links can be opened, not {p.scheme}:")
    if p.username is not None or p.password is not None:
        raise FetchError("links that contain a user name or password are not opened")
    if not host or re.search(r"[\s\x00-\x1f]", host):
        raise FetchError("that is not a valid web address")
    netloc = (f"[{host}]" if ":" in host else host) + (f":{port}" if port else "")
    return urlunsplit((p.scheme, netloc, quote(p.path or "/", safe="/%:@!$&'()*+,;=~-._"),
                       quote(p.query, safe="/%:@!$&'()*+,;=~-._?"), ""))


def _is_public(address: str) -> bool:
    ip = ipaddress.ip_address(address.split("%")[0])
    ip = getattr(ip, "ipv4_mapped", None) or ip
    return ip.is_global and not ip.is_multicast


def _refuse(host: str) -> FetchError:
    return FetchError(f"{host} is an address on this computer or a private network, so it is not opened. "
                      "Paste the page's HTML instead")


def _check_host(host: str, port: int, proxied: bool) -> None:
    try:
        found = {str(info[4][0]) for info in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)}
    except (OSError, UnicodeError) as e:
        if proxied and host != "localhost" and not host.endswith(".localhost"):
            return                           # only the proxy can resolve names on this network
        raise FetchError(f"cannot find the site {host}") from e
    if not all(_is_public(a) for a in found):
        raise _refuse(host)


def _check_peer(conn: http.client.HTTPConnection) -> None:
    if not _is_public(conn.sock.getpeername()[0]):
        conn.close()
        raise _refuse(conn.host)


class _HTTPConnection(http.client.HTTPConnection):
    def connect(self) -> None:
        super().connect()
        _check_peer(self)


class _HTTPSConnection(http.client.HTTPSConnection):
    def connect(self) -> None:
        super().connect()
        _check_peer(self)


class _HTTPHandler(urllib.request.HTTPHandler):
    def http_open(self, req: urllib.request.Request) -> Any:
        return self.do_open(_HTTPConnection, req)


class _HTTPSHandler(urllib.request.HTTPSHandler):
    def https_open(self, req: urllib.request.Request) -> Any:
        return self.do_open(_HTTPSConnection, req)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Hand redirects back to :func:`fetch_page`, which checks the new address first."""

    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


def _open(url: str) -> Any:
    """Request ``url`` once. A redirect or an error status raises ``HTTPError``."""
    p = urlsplit(url)
    host = p.hostname or ""
    proxied = p.scheme in urllib.request.getproxies() and not urllib.request.proxy_bypass(host)
    _check_host(host, p.port or (443 if p.scheme == "https" else 80), proxied)
    handlers: list[Any] = [_NoRedirect()]
    if not proxied:
        handlers += [urllib.request.ProxyHandler({}), _HTTPHandler(), _HTTPSHandler()]
    return urllib.request.build_opener(*handlers).open(urllib.request.Request(url, headers=HEADERS), timeout=TIMEOUT)


def _read(resp: Any, deadline: float) -> bytes:
    too_big = FetchError(f"the page is larger than {MAX_PAGE // (1024 * 1024)} MB")
    data = bytearray()
    while chunk := resp.read1(65536):
        data += chunk
        if len(data) > MAX_PAGE:
            raise too_big
        if time.monotonic() > deadline:
            raise FetchError("the site took too long to answer")
    encoding = (resp.headers.get("Content-Encoding") or "identity").strip().lower()
    if encoding in ("identity", ""):
        return bytes(data)
    if encoding not in ("gzip", "x-gzip"):
        raise FetchError(f"the site sent the page in an unsupported encoding ({encoding})")
    unzip = zlib.decompressobj(31)
    try:
        out = unzip.decompress(bytes(data), MAX_PAGE + 1)
    except zlib.error as e:
        raise FetchError("the site sent a damaged page") from e
    if len(out) > MAX_PAGE:
        raise too_big
    return out


def _decode(data: bytes, charset: str | None) -> str:
    """Decode like a browser: byte-order mark, then the HTTP header, then ``<meta charset>``, then UTF-8."""
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return data.decode("utf-16", "replace")
    if data.startswith(b"\xef\xbb\xbf"):
        return data.decode("utf-8-sig", "replace")
    meta = _META_CHARSET.search(data[:4096])
    for name in (charset, meta.group(1).decode("ascii", "replace") if meta else None):
        if name:
            with contextlib.suppress(LookupError):
                return data.decode(name, "replace")
    return data.decode("utf-8", "replace")


def fetch_page(url: str) -> Page:
    """Download ``url``. Raises :class:`FetchError` with a readable message if that fails or is not allowed."""
    url = clean_url(url)
    deadline = time.monotonic() + DEADLINE
    for _ in range(MAX_REDIRECTS + 1):
        try:
            with _open(url) as resp:
                ctype = resp.headers.get_content_type() if resp.headers.get("Content-Type") else "text/html"
                if not (ctype.startswith("text/") or ctype.endswith(("xml", "json"))):
                    raise FetchError(f"the link is not a web page (it is {ctype})")
                content = _decode(_read(resp, deadline), resp.headers.get_content_charset())
                return Page(url, content, "html" if ctype in ("text/html", "application/xhtml+xml") else "text")
        except urllib.error.HTTPError as e:
            target = e.headers.get("Location") if e.code in (301, 302, 303, 307, 308) else None
            e.close()
            if not target:
                raise FetchError(f"the site answered with error {e.code}. If the page opens in your browser, "
                                 "paste its HTML instead") from e
            url = clean_url(urljoin(url, target))
        except FetchError:
            raise
        except (OSError, http.client.HTTPException, ValueError) as e:
            reason = getattr(e, "reason", None) or e
            raise FetchError(f"cannot open the link ({reason})") from e
        if time.monotonic() > deadline:
            raise FetchError("the site took too long to answer")
    raise FetchError("the link redirects too many times")
