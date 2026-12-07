"""Authenticated outbound delivery to an explicitly configured receiver."""

import argparse
import re
from collections.abc import Iterable
from http.client import HTTPException
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

_TOKEN = re.compile(r"[A-Za-z0-9._~+/-]+=*")


def receiver_url(value: str) -> str:
    if any(character.isspace() or ord(character) < 32 for character in value):
        raise argparse.ArgumentTypeError("receiver URL contains whitespace or control characters")
    if any(character in value for character in "\\?#"):
        raise argparse.ArgumentTypeError("receiver URL must omit query, fragment, and backslash")
    try:
        url = urlsplit(value)
        port = url.port
    except ValueError as error:
        raise argparse.ArgumentTypeError("invalid receiver URL") from error
    if not url.hostname or url.username is not None or not url.path or port == 0:
        raise argparse.ArgumentTypeError("provide a receiver host and path without credentials")
    if url.scheme == "https":
        return value
    if url.scheme == "http" and url.hostname in ("127.0.0.1", "::1"):
        # Standard-library HTTP is permitted only when explicitly targeting loopback.
        return value
    raise argparse.ArgumentTypeError("use HTTPS or explicitly target a local loopback test receiver")


def validate_token(token: str) -> str:
    if not 1 <= len(token) <= 4096 or not _TOKEN.fullmatch(token):
        raise ValueError("provide a valid bearer token")
    return token


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class Delivery:
    def __init__(self, url: str, token: str):
        self._url = url
        self._token = validate_token(token)
        self._opener = build_opener(ProxyHandler({}), _NoRedirect())

    def post(self, events: Iterable[str]) -> int | None:
        body = ('{"events":[' + ",".join(events) + "]}").encode()
        return self.send_json(body)

    def send_json(self, body: bytes, *, headers: dict | None = None) -> int | None:
        request = Request(
            self._url,
            data=body,
            headers={
                **(headers or {}),
                "Authorization": f"Bearer {self._token}",
                "Content-Type": "application/json",
            },
            method="POST",
        )
        try:
            with self._opener.open(request, timeout=3) as response:
                return response.status
        except HTTPError as error:
            with error:
                return error.code
        except (OSError, HTTPException):
            return None
