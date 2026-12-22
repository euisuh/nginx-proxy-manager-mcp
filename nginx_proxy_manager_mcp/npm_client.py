import os
import re
from typing import Any

import httpx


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
        self._version: tuple[int, int] | None = None
        self._http = httpx.Client(timeout=30)

    def _send(self, method: str, path: str, **kwargs: Any) -> httpx.Response:
        method = method.upper()
        try:
            return self._http.request(method, f"{self.base_url}/api{path}", **kwargs)
        except httpx.TimeoutException:
            advice = ""
            if method != "GET" and path != "/tokens":
                advice = "; request may have completed"
                if method == "POST" and path.startswith("/nginx/certificates"):
                    advice += "; check list_certificates before retrying"
            raise NPMTimeoutError(f"NPM timed out ({method} {path}){advice}") from None
        except httpx.RequestError as exc:
            raise NPMConnectionError(
                f"Cannot reach NPM at {self._redact(self.base_url)} ({method} {path}): "
                f"{type(exc).__name__}: {self._redact(str(exc))}"
            ) from None

    def _redact(self, detail: str, extra: list[str] | None = None) -> str:
        detail = re.sub(r"(https?://)[^/\s@]+@", r"\1", detail, flags=re.IGNORECASE)
        url = httpx.URL(self.base_url)
        for secret in sorted(
            filter(None, [self._password, self._email, self.token, url.username, url.password, *(extra or [])]),
            key=len, reverse=True,
        ):
            detail = detail.replace(secret, "<redacted>")
        return detail

    def _raise_api_error(
        self, method: str, path: str, resp: httpx.Response, secrets: list[str] | None = None,
    ) -> None:
        detail = ""
        if resp.content:
            try:
                body = resp.json()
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

    def _authenticate(self) -> None:
        resp = self._send(
            "POST", "/tokens", json={"identity": self._email, "secret": self._password},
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
        self.token = token

    def _auth_headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.token}"}

    def request(self, method: str, path: str, **kwargs: Any) -> Any:
        payload = kwargs.get("json") or {}
        secrets = []
        if path.startswith("/nginx/access-lists"):
            secrets = [item["password"] for item in payload.get("items", []) if item.get("password")]
        if method.upper() == "POST" and path.startswith("/nginx/certificates"):
            meta = payload.get("meta", {})
            credentials = meta.get("dns_provider_credentials")
            if credentials:
                secrets = [credentials, *(line.partition("=")[2].strip() for line in credentials.splitlines())]
            propagation = meta.get("propagation_seconds") or 0
            read_timeout = 3600 if path.endswith("/renew") else min(3600, max(300, propagation + 120))
            kwargs.setdefault("timeout", httpx.Timeout(30, read=read_timeout))
        if not self.token:
            self._authenticate()
        resp = self._send(method, path, headers=self._auth_headers(), **kwargs)
        if resp.status_code == 401:
            self._authenticate()
            resp = self._send(method, path, headers=self._auth_headers(), **kwargs)
        if resp.status_code == 401:
            raise NPMAPIError(method, path, resp.status_code, "bad credentials")
        if not resp.is_success:
            sent_token = resp.request.headers.get("Authorization", "").removeprefix("Bearer ")
            self._raise_api_error(method, path, resp, [*secrets, sent_token])
        if not resp.content:
            return None
        try:
            return resp.json()
        except ValueError:
            raise NPMAPIError(method, path, resp.status_code, "invalid JSON response") from None

    def npm_version(self) -> tuple[int, int]:
        """(major, minor) from NPM's unauthenticated GET /api/, cached per process."""
        if self._version is None:
            resp = self._send("GET", "/")
            if not resp.is_success:
                self._raise_api_error("GET", "/", resp)
            version = resp.json().get("version") or {}
            # ponytail: builds that report no version are assumed current (>= 2.13).
            self._version = (int(version.get("major", 2)), int(version.get("minor", 13)))
        return self._version

    def get(self, path: str, **kwargs: Any) -> Any:
        return self.request("GET", path, **kwargs)

    def post(self, path: str, **kwargs: Any) -> Any:
        return self.request("POST", path, **kwargs)

    def put(self, path: str, **kwargs: Any) -> Any:
        return self.request("PUT", path, **kwargs)

    def delete(self, path: str, **kwargs: Any) -> Any:
        return self.request("DELETE", path, **kwargs)

    def close(self) -> None:
        self._http.close()

    def __enter__(self) -> "NPMClient":
        return self

    def __exit__(self, *args: Any) -> None:
        self.close()
