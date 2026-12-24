from __future__ import annotations

import os
from collections.abc import Callable
from concurrent.futures import Future, wait
from datetime import datetime, timedelta, timezone
from functools import partial
from threading import Lock, Thread
from typing import Annotated, Optional, TYPE_CHECKING
from uuid import uuid4

from anyio import from_thread
from fastmcp import Context

from pydantic import Field, StrictInt

if TYPE_CHECKING:
    from fastmcp import FastMCP
    from nginx_proxy_manager_mcp.npm_client import NPMClient

from nginx_proxy_manager_mcp.npm_client import NPMAPIError, NPMConnectionError, NPMTimeoutError
from nginx_proxy_manager_mcp.tools import register_tools
from nginx_proxy_manager_mcp.tools.filters import filter_items
from nginx_proxy_manager_mcp.tools.payloads import letsencrypt_payload, redact_certificate_payload
from nginx_proxy_manager_mcp.tools.previews import dry_run_preview
from nginx_proxy_manager_mcp.tools.usage import find_usages, in_use_guard
from nginx_proxy_manager_mcp.validation import validate_domain_names, validate_email, validate_positive_id


def _domains(names: list[str]) -> frozenset[str]:
    return frozenset(name.lower().rstrip(".") for name in names)


class _DaemonPool:
    """Daemon-thread runner: a slow cert POST must not block interpreter exit (jobs don't survive restarts)."""

    def __init__(self) -> None:
        self._threads: list[Thread] = []

    def submit(self, fn: Callable[[], dict]) -> Future[dict]:
        future: Future[dict] = Future()

        def target() -> None:
            try:
                future.set_result(fn())
            except BaseException as exc:  # noqa: BLE001 - delivered through the future
                future.set_exception(exc)

        thread = Thread(target=target, daemon=True)
        self._threads = [t for t in self._threads if t.is_alive()] + [thread]
        thread.start()
        return future

    def shutdown(self, wait: bool = True) -> None:
        for thread in self._threads if wait else ():
            thread.join()


class SSLCertTools:
    def __init__(self, client: NPMClient) -> None:
        self.client = client
        self._guard = Lock()
        self._issuing: set[object] = set()
        self._jobs: dict[str, tuple[Future[dict], list[str]]] = {}
        self._workers = _DaemonPool()

    def _run_issuance(
        self, payload: dict | None, background: bool, ctx: Context | None,
        finish: Callable[[dict], dict] | None = None, *, force_new: bool = False,
        key: object = None, work: Callable[[], dict] | None = None, step: str = "create_certificate",
    ) -> dict:
        # key/work/step let renewal share the dedupe, capacity, keepalive and job machinery.
        if work is None:
            assert payload is not None
            domains = _domains(payload["domain_names"])
            key = domains
            work = partial(self._issue_certificate, payload, domains, force_new=force_new)
        steps = [step]

        def run() -> dict:
            certificate = None
            try:
                certificate = work()
                if finish is None or certificate.get("ok") is False:
                    return certificate
                with self._guard:
                    steps.append("create_proxy_host")
                return finish(certificate)
            except Exception as exc:
                if not background:
                    raise
                result: dict = {"ok": False, "failed_step": steps[-1], "error": self.client._redact(str(exc))[:512] or type(exc).__name__}
                if certificate is not None:
                    result["reused_certificate" if certificate.get("reused") else "created_certificate"] = certificate
                return result
            finally:
                with self._guard:
                    self._issuing.remove(key)

        with self._guard:
            if key in self._issuing:
                return {"ok": False, "error": "issuance already in progress"}
            if len(self._issuing) >= 4:
                return {"ok": False, "error": "certificate issuance is at capacity"}
            self._issuing.add(key)
            if background or ctx is not None:
                future = self._workers.submit(run)
                if background:
                    job_id = uuid4().hex
                    self._jobs[job_id] = (future, steps)
                    while len(self._jobs) > 32:
                        oldest_finished = next(key for key, (job, _) in self._jobs.items() if job.done())
                        del self._jobs[oldest_finished]
                    return {"ok": True, "job_id": job_id, "status": "running"}

        if ctx is None:
            return run()
        progress = 0
        while not wait([future], timeout=5).done:
            progress += 1
            from_thread.run(partial(ctx.report_progress, progress, message="Waiting for NPM certificate workflow"))
        return future.result()

    def get_certificate_job(
        self, job_id: Annotated[str, Field(description="Job ID returned by a background certificate request.")],
    ) -> dict:
        """Get the current step or final result of a background certificate job. Poll with the ID returned by a certificate creation tool started with background=True. Returns completed steps and the final certificate or proxy creation result when available."""
        with self._guard:
            job = self._jobs.get(job_id)
            if job is None:
                return {"ok": False, "error": "certificate job not found"}
            future, stages = job
            steps = list(stages)
            if not future.done():
                return {"status": "running", "step": steps[-1], "completed_steps": steps[:-1]}
        result = future.result()
        if result.get("ok") is False:
            return {"status": "failed", "step": result.get("failed_step", steps[-1]), "completed_steps": steps[:-1], "result": result}
        return {"status": "succeeded", "completed_steps": steps, "result": result}

    def _issue_certificate(self, payload: dict, domains: frozenset[str], *, force_new: bool) -> dict:
        reuse_days = int(os.environ.get("NPM_CERT_REUSE_MIN_DAYS") or "30")
        if not 0 <= reuse_days <= 3650:
            raise ValueError("NPM_CERT_REUSE_MIN_DAYS must be between 0 and 3650")
        minimum_expiry = datetime.now(timezone.utc) + timedelta(days=reuse_days)
        previous_ids: set[int] | None = None
        try:
            certificates = self.list_certificates()
            previous_ids = {cert["id"] for cert in certificates if type(cert.get("id")) is int}
            for cert in ([] if force_new else certificates):
                certificate_id = cert.get("id")
                if type(certificate_id) is not int or certificate_id <= 0:
                    continue
                if cert.get("provider") != "letsencrypt" or _domains(cert.get("domain_names") or []) != domains:
                    continue
                try:
                    expiry = datetime.fromisoformat(cert["expires_on"].replace("Z", "+00:00"))
                except (AttributeError, KeyError, TypeError, ValueError):
                    continue
                if expiry.tzinfo is None:
                    expiry = expiry.replace(tzinfo=timezone.utc)
                if expiry > minimum_expiry:
                    return {**cert, "reused": True}
            certificate = self.client.post("/nginx/certificates", json=payload)
            certificate_id = certificate.get("id") if isinstance(certificate, dict) else None
            if type(certificate_id) is not int or certificate_id <= 0:
                return self._issuance_failure("NPM did not return a certificate id", certificate)
            return certificate
        except (NPMAPIError, NPMConnectionError) as exc:
            recovered = None
            uncertain = isinstance(exc, NPMTimeoutError)
            if uncertain and previous_ids is not None:
                try:
                    matches = [
                        cert for cert in self.list_certificates()
                        if type(cert.get("id")) is int and cert["id"] > 0 and cert["id"] not in previous_ids
                        and cert.get("provider") == "letsencrypt"
                        and _domains(cert.get("domain_names") or []) == domains
                    ]
                    if len(matches) == 1:
                        recovered = matches[0]
                except (NPMAPIError, NPMConnectionError):
                    pass
            result = self._issuance_failure(str(exc), recovered)
            if uncertain:
                result["certificate_creation_uncertain"] = True
            return result

    @staticmethod
    def _issuance_failure(error: str, certificate: dict | None) -> dict:
        return {
            "ok": False, "failed_step": "create_certificate", "error": error,
            "created_certificate": certificate, "created_proxy_host": None,
        }

    def list_certificates(
        self,
        domain: Annotated[Optional[str], Field(description="Case-insensitive substring to match against any domain name; omit for all domains.")] = None,
        compact: Annotated[bool, Field(description="Return only summary fields when True; defaults to full NPM objects.")] = False,
    ) -> list[dict]:
        """List SSL certificates known to NPM, including expiry information when provided by NPM. Use this to inspect available certificates; create_letsencrypt_cert requests a new certificate and renew_certificate renews an existing one. This is read-only and makes no certificate request. Filter domain names by a case-insensitive substring with domain. Set compact=True to return only summary fields. Returns certificate objects with IDs, domains, provider, and expiry fields."""
        return filter_items(
            self.client.get("/nginx/certificates"),
            domain=domain,
            compact=compact,
            compact_keys=(
                "id",
                "provider",
                "domain_names",
                "expires_on",
            ),
        )

    def create_letsencrypt_cert(
        self,
        domain_names: Annotated[list[str], Field(description="Domain names routed by this host or certificate.")],
        email: Annotated[Optional[str], Field(description="Let's Encrypt account email. Required on NPM before 2.13; ignored on 2.13+, where NPM uses the NPM user's account email.")] = None,
        dns_challenge: Annotated[bool, Field(description="Use DNS-01 validation instead of HTTP-01. Required for wildcard domains; needs dns_provider and dns_provider_credentials.")] = False,
        dns_provider: Annotated[Optional[str], Field(description="Certbot DNS plugin ID known to NPM, for example cloudflare, route53 or digitalocean. Only with dns_challenge=True.")] = None,
        dns_provider_credentials: Annotated[Optional[str], Field(description="Credentials file contents for the DNS plugin, for example 'dns_cloudflare_api_token = ...'. Only with dns_challenge=True. The MCP server removes credentials from NPM responses and redacts them in dry-run previews.")] = None,
        propagation_seconds: Annotated[Optional[StrictInt], Field(description="Seconds to wait for DNS propagation before validation; omit for the plugin default. Only with dns_challenge=True.")] = None,
        dry_run: Annotated[bool, Field(description="When True, return the exact request preview without changing NPM.")] = False,
        background: Annotated[bool, Field(description="Return a job ID immediately; poll with get_certificate_job.")] = False,
        ctx: Context = None,  # type: ignore[assignment]
        force_new: Annotated[bool, Field(description="Request a new certificate even when a reusable one exists.")] = False,
    ) -> dict:
        """Request a new Let's Encrypt certificate for the supplied domains, over HTTP-01 by default or DNS-01 with dns_challenge=True (required for wildcards). Use this when a certificate is needed without creating a proxy host; create_proxy_host_with_letsencrypt also creates an HTTPS-forced host. This sends a certificate request to NPM and may contact Let's Encrypt. Returns the certificate object with its ID, domains, and status. Set dry_run=True to preview the exact request without changing NPM."""
        validate_domain_names(domain_names)
        if email is not None:
            validate_email(email)
        payload, notes = letsencrypt_payload(
            self.client, domain_names, email, dns_challenge,
            dns_provider, dns_provider_credentials, propagation_seconds, dry_run=dry_run,
        )
        if dry_run:
            return {**dry_run_preview("POST", "/nginx/certificates", redact_certificate_payload(payload)), **notes}
        return self._run_issuance(payload, background, ctx, force_new=force_new)

    def get_certificate(self, id: Annotated[StrictInt, Field(description="ID of the certificate, from list_certificates.")]) -> dict:
        """Fetch one certificate by ID, including provider, domain names, expiry and meta. Use this for one certificate's details; use list_certificates to find IDs and find_host_by_domain to see which hosts use it. This is read-only and omits DNS provider credentials and private keys. Returns the NPM certificate object."""
        validate_positive_id(id)
        return self.client.get(f"/nginx/certificates/{id}")

    def delete_certificate(self, id: Annotated[StrictInt, Field(description="ID of the certificate to delete, from list_certificates.")], dry_run: Annotated[bool, Field(description="When True, return the exact request preview without changing NPM.")] = False, force: Annotated[bool, Field(description="Delete even if proxy hosts, redirection hosts or streams still use the certificate.")] = False) -> bool | dict:
        """Permanently delete a certificate by ID, for example one left behind when create_proxy_host_with_letsencrypt fails at the proxy step. NPM also revokes Let's Encrypt certificates on delete and does not detach hosts that use it, so this refuses and returns {"ok": false, "used_by": [...]} while any host uses the certificate; detach with update_proxy_host(certificate_id=0) first, or pass force=True. Deletion cannot be undone. Returns True on success. Set dry_run=True to preview the exact request without changing NPM."""
        validate_positive_id(id)
        if blocked := in_use_guard(find_usages(self.client, "certificate_id", id), force):
            return blocked
        if dry_run:
            return dry_run_preview("DELETE", f"/nginx/certificates/{id}")
        return self.client.delete(f"/nginx/certificates/{id}")

    def renew_certificate(
        self,
        id: Annotated[StrictInt, Field(description="ID of the certificate to renew, from list_certificates.")],
        dry_run: Annotated[bool, Field(description="When True, return the exact request preview without changing NPM.")] = False,
        background: Annotated[bool, Field(description="Return a job ID immediately; poll with get_certificate_job.")] = False,
        ctx: Context = None,  # type: ignore[assignment]
    ) -> dict:
        """Request renewal of an existing certificate by ID. Use this for a certificate already managed by NPM; use create_letsencrypt_cert to request a new certificate. This triggers NPM certificate renewal processing and may contact the certificate provider; a second renewal of the same ID while one runs returns "already in progress". If the request times out, the result has renewal_uncertain=true: do not retry, check get_certificate expires_on instead (Let's Encrypt limits duplicate certificates to 5 per week). Returns the certificate operation result, including available certificate fields. Set dry_run=True to preview the exact request without changing NPM, or background=True to get a job ID for get_certificate_job."""
        validate_positive_id(id)
        if dry_run:
            return dry_run_preview("POST", f"/nginx/certificates/{id}/renew")

        def renew() -> dict:
            try:
                return self.client.post(f"/nginx/certificates/{id}/renew")
            except NPMTimeoutError as exc:
                return {"ok": False, "failed_step": "renew_certificate", "error": str(exc), "renewal_uncertain": True}

        return self._run_issuance(None, background, ctx, key=("renew", id), work=renew, step="renew_certificate")


def register_ssl_cert_tools(mcp: FastMCP, client: NPMClient, *, read_only: bool = False, tools: SSLCertTools | None = None) -> None:
    tools = tools or SSLCertTools(client)
    register_tools(mcp, (
        tools.list_certificates,
        tools.get_certificate,
        tools.get_certificate_job,
        tools.create_letsencrypt_cert,
        tools.delete_certificate,
        tools.renew_certificate,
    ), read_only)
