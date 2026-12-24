import asyncio
import json
import os
import re
import ssl
import sys
from threading import Lock
from time import monotonic
from typing import Any

import httpx


_CERTIFICATE_SECRETS = {"certificate_key", "dns_provider_credentials"}
_ERROR_SECRETS = _CERTIFICATE_SECRETS | {"password", "secret", "token", "authorization", "hint", "advanced_config"}


def omit_fields(value: Any, fields: set[str]) -> Any:
    if isinstance(value, dict):
        return {key: omit_fields(item, fields) for key, item in value.items() if key.lower() not in fields}
    if isinstance(value, list):
        return [omit_fields(item, fields) for item in value]
    return value


def payload_secrets(value: Any) -> list[str]:
    """Secret strings (and their lines) found in a request payload, for scrubbing error text."""
    found: list[str] = []
    if isinstance(value, dict):
        for key, item in value.items():
            if key.lower() in _ERROR_SECRETS and isinstance(item, str):
                found += [item, *(line.strip() for line in item.splitlines() if len(line.strip()) >= 4)]
            else:
                found += payload_secrets(item)
    elif isinstance(value, list):
        for item in value:
            found += payload_secrets(item)
    return found


class NPMAPIError(RuntimeError):
    """Actionable, redacted error from the Nginx Proxy Manager API."""

    def __init__(self, method: str, path: str, status_code: int, detail: str) -> None:
        self.method = method.upper()
        self.path = path
        self.status_code = status_code
        self.detail = detail
        super().__init__(f"NPM API {self.method} {self.path} failed: HTTP {status_code}: {detail}")


class NPMConnectionError(RuntimeError):
    """NPM could not be reached (DNS, refused connection, TLS)."""


class NPMTimeoutError(NPMConnectionError):
    """NPM did not respond within the request timeout."""


class NPMClient:
    def __init__(self) -> None:
        self.base_url = os.environ["NPM_URL"].rstrip("/")
        self._email = os.environ["NPM_EMAIL"]
        self._password = os.environ["NPM_PASSWORD"]
        self.token: str | None = None
        self._token_lock = Lock()
        self._version: tuple[int, int] | None = None
        self._verify = self._tls_verify()

    @staticmethod
    def _tls_verify() -> ssl.SSLContext | bool:
        """TLS verification for NPM_URL: NPM_CA_FILE trusts a private CA; NPM_VERIFY_TLS=false disables checks."""
        ca_file = os.environ.get("NPM_CA_FILE", "").strip()
        disabled = os.environ.get("NPM_VERIFY_TLS", "").strip().lower() in ("0", "false", "no")
        if ca_file and disabled:
            raise ValueError("NPM_CA_FILE and NPM_VERIFY_TLS=false are mutually exclusive")
        if disabled:
            print("WARNING: NPM_VERIFY_TLS=false disables TLS verification for NPM_URL", file=sys.stderr)
            return False
        # trust_env=False ignores SSL_CERT_FILE, so the CA bundle must be passed explicitly.
        return ssl.create_default_context(cafile=ca_file) if ca_file else True

    def _send(self, method: str, path: str, *, sensitive: bool = False, deadline: float | None = None, **kwargs: Any) -> httpx.Response:
        method = method.upper()
        try:
            url = f"{self.base_url}/api{path}"
            remaining = 30 if deadline is None else deadline - monotonic()
            if remaining <= 0:
                raise httpx.TimeoutException("request deadline expired")
            kwargs.setdefault("timeout", remaining)
            # Closing the loop must not wait for a stalled system DNS lookup.
            loop = asyncio.new_event_loop()
            try:
                return loop.run_until_complete(self._send_bounded(method, url, remaining, **kwargs))
            finally:
                try:
                    loop.run_until_complete(loop.shutdown_asyncgens())
                finally:
                    loop.close()
        except (asyncio.TimeoutError, httpx.TimeoutException):
            advice = ""
            if method != "GET" and path != "/tokens":
                advice = "; request may have completed"
                if method == "POST" and path.startswith("/nginx/certificates"):
                    advice += "; check list_certificates before retrying"
            raise NPMTimeoutError(f"NPM timed out ({method} {path}){advice}") from None
        except httpx.RequestError as exc:
            detail = type(exc).__name__
            if not sensitive:
                detail += f": {self._redact(str(exc))}"
            raise NPMConnectionError(
                f"Cannot reach NPM at {self._redact(self.base_url)} ({method} {path}): "
                f"{detail}"
            ) from None

    async def _send_bounded(self, method: str, url: str, budget: float, **kwargs: Any) -> httpx.Response:
        async def receive() -> httpx.Response:
            async with httpx.AsyncClient(trust_env=False, verify=self._verify) as client:
                headers = {**kwargs.pop("headers", {}), "Accept-Encoding": "identity"}
                async with client.stream(method, url, headers=headers, **kwargs) as response:
                    if response.headers.get("content-encoding", "identity").lower() != "identity":
                        raise NPMConnectionError("NPM returned an unsupported response encoding")
                    body = bytearray()
                    async for chunk in response.aiter_bytes():
                        if len(body) + len(chunk) > 8 * 1024 * 1024:
                            raise NPMConnectionError("NPM response exceeds 8 MiB")
                        body.extend(chunk)
                    return httpx.Response(
                        response.status_code, headers=response.headers, content=bytes(body),
                        request=response.request,
                    )

        return await asyncio.wait_for(receive(), timeout=budget)

    def _redact(self, detail: str, extra: list[str] | None = None) -> str:
        detail = re.sub(r"(https?://)[^/\s@]+@", r"\1", detail, flags=re.IGNORECASE)
        url = httpx.URL(self.base_url)
        for secret in sorted(
            filter(None, [self._password, self._email, self.token, url.username, url.password, *(extra or [])]),
            key=len, reverse=True,
        ):
            forms = {secret, repr(secret)[1:-1], json.dumps(secret)[1:-1]}
            for form in sorted(forms, key=len, reverse=True):
                detail = detail.replace(form, "<redacted>")
        return detail

    def _raise_api_error(
        self, method: str, path: str, resp: httpx.Response, secrets: list[str] | None = None,
        *, sensitive: bool = False,
    ) -> None:
        detail = ""
        if sensitive:
            detail = "request failed"
        elif resp.content:
            try:
                body = omit_fields(resp.json(), _ERROR_SECRETS)
            except ValueError:
                detail = resp.text.strip()
            else:
                if isinstance(body, dict):
                    error = body.get("error")
                    # NPM's error handler responds with {"error": {"code": ..., "message": ...}}.
                    if isinstance(error, dict) and error.get("message"):
                        error = error["message"]
                    detail = str(body.get("message") or error or body.get("detail") or body)
                else:
                    detail = str(body)
        if not detail:
            detail = resp.reason_phrase or "request failed"
        raise NPMAPIError(method, path, resp.status_code, self._redact(detail, secrets)[:512])

    def _authenticate(self, deadline: float | None = None) -> str:
        resp = self._send(
            "POST", "/tokens", json={"identity": self._email, "secret": self._password},
            deadline=min(deadline, monotonic() + 30) if deadline is not None else None,
        )
        if not resp.is_success:
            detail = "bad credentials" if resp.status_code in {401, 403} else "authentication failed"
            raise NPMAPIError("POST", "/tokens", resp.status_code, detail)
        try:
            token = resp.json()["token"]
        except (ValueError, KeyError, TypeError):
            token = None
        if not isinstance(token, str) or not token:
            raise NPMAPIError("POST", "/tokens", resp.status_code, "invalid authentication response")
        return token

    def _refresh_token(self, rejected_token: str | None, deadline: float | None = None) -> str:
        lock_timeout = -1 if deadline is None else max(0.0, deadline - monotonic())
        if not self._token_lock.acquire(timeout=lock_timeout):
            raise NPMTimeoutError("NPM timed out waiting for authentication")
        try:
            token = self.token
            if not token or token == rejected_token:
                self.token = token = self._authenticate(deadline)
            return token
        finally:
            self._token_lock.release()

    def request(self, method: str, path: str, **kwargs: Any) -> Any:
        return self._request(method, path, **kwargs)

    def _request(self, method: str, path: str, *, deadline: float | None = None, **kwargs: Any) -> Any:
        payload = kwargs.get("json") or {}
        write = method.upper() != "GET"
        credentials = write and path.startswith(("/nginx/access-lists", "/nginx/certificates"))
        directives = write and path.startswith(("/nginx/proxy-hosts", "/nginx/redirection-hosts")) and bool(
            payload.get("advanced_config")
            or any(row.get("advanced_config") for row in payload.get("locations") or [] if isinstance(row, dict))
        )
        sensitive = credentials or directives
        if method.upper() == "POST" and path.startswith("/nginx/certificates"):
            meta = payload.get("meta", {})
            propagation = meta.get("propagation_seconds") or 0
            read_timeout = 3600 if path.endswith("/renew") else min(3600, max(300, propagation + 120))
            kwargs.setdefault("timeout", httpx.Timeout(30, read=read_timeout))
        timeout = kwargs.get("timeout", 30)
        if isinstance(timeout, (int, float)):
            kwargs.pop("timeout", None)
        if deadline is None:
            budget = timeout.read if isinstance(timeout, httpx.Timeout) else timeout
            deadline = monotonic() + (30 if budget is None else budget)
        token = self.token or self._refresh_token(None, deadline)
        resp = self._send(method, path, headers={"Authorization": f"Bearer {token}"}, sensitive=sensitive, deadline=deadline, **kwargs)
        if resp.status_code == 401:
            token = self._refresh_token(token, deadline)
            resp = self._send(method, path, headers={"Authorization": f"Bearer {token}"}, sensitive=sensitive, deadline=deadline, **kwargs)
        if (
            resp.status_code == 400 and method.upper() == "POST" and path == "/nginx/certificates"
            and "letsencrypt_email" in payload.get("meta", {})
            and any(field in resp.text.lower() for field in ("letsencrypt_email", "additionalproperties"))
        ):
            self._version = None
            if self._npm_version(deadline) >= (2, 13):
                meta = omit_fields(payload["meta"], {"letsencrypt_email", "letsencrypt_agree"})
                return self._request(method, path, deadline=deadline, **{**kwargs, "json": {**payload, "meta": meta}})
        if resp.status_code == 401:
            raise NPMAPIError(method, path, resp.status_code, "bad credentials")
        if not resp.is_success:
            sent_token = resp.request.headers.get("Authorization", "").removeprefix("Bearer ")
            secrets = [sent_token, *(payload_secrets(payload) if credentials else [])]
            self._raise_api_error(method, path, resp, secrets, sensitive=directives)
        if not resp.content:
            return None
        try:
            return omit_fields(resp.json(), _CERTIFICATE_SECRETS)
        except ValueError:
            raise NPMAPIError(method, path, resp.status_code, "invalid JSON response") from None

    def npm_version(self) -> tuple[int, int]:
        """(major, minor) from NPM's unauthenticated GET /api/, cached per process."""
        return self._npm_version()

    def _npm_version(self, deadline: float | None = None) -> tuple[int, int]:
        cached = self._version
        if cached is not None:
            return cached
        resp = self._send("GET", "/", deadline=deadline)
        if not resp.is_success:
            self._raise_api_error("GET", "/", resp)
        try:
            version = resp.json().get("version", {})
            # Builds that omit version are assumed current (>= 2.13).
            parsed = (int(version.get("major", 2)), int(version.get("minor", 13)))
        except (ValueError, AttributeError, TypeError, OverflowError):
            raise NPMAPIError("GET", "/", resp.status_code, "unrecognised version response") from None
        self._version = parsed
        return parsed

    def get(self, path: str, **kwargs: Any) -> Any:
        return self.request("GET", path, **kwargs)

    def post(self, path: str, **kwargs: Any) -> Any:
        return self.request("POST", path, **kwargs)

    def put(self, path: str, **kwargs: Any) -> Any:
        return self.request("PUT", path, **kwargs)

    def delete(self, path: str, **kwargs: Any) -> Any:
        return self.request("DELETE", path, **kwargs)

    def close(self) -> None:
        """Requests own and close their HTTP connections."""

    def __enter__(self) -> "NPMClient":
        return self

    def __exit__(self, *args: Any) -> None:
        self.close()
