from __future__ import annotations

from typing import Any

_RESOURCES = (("proxy_host", "proxy-hosts"), ("redirection_host", "redirection-hosts"), ("stream", "streams"))


def find_usages(client: Any, field: str, resource_id: int, *, types: tuple[str, ...] | None = None) -> list[dict]:
    """Hosts whose `field` (e.g. certificate_id) references resource_id, as {"type", "id"} rows."""
    used_by = []
    for host_type, path in _RESOURCES:
        if types is not None and host_type not in types:
            continue
        for host in client.get(f"/nginx/{path}"):
            if host.get(field) == resource_id:
                used_by.append({"type": host_type, "id": host["id"]})
    return used_by


def in_use_guard(used_by: list[dict], force: bool) -> dict | None:
    if used_by and not force:
        return {"ok": False, "used_by": used_by, "error": "resource is in use; detach it first or pass force=True"}
    return None
