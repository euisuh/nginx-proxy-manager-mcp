from __future__ import annotations
from typing import Annotated, Optional, TYPE_CHECKING

from pydantic import Field, StrictInt

if TYPE_CHECKING:
    from fastmcp import FastMCP
    from nginx_proxy_manager_mcp.npm_client import NPMClient

from nginx_proxy_manager_mcp.tools import register_tools
from nginx_proxy_manager_mcp.tools.payloads import resource_update_lock, update_payload
from nginx_proxy_manager_mcp.tools.previews import dry_run_preview
from nginx_proxy_manager_mcp.tools.usage import find_usages, in_use_guard
from nginx_proxy_manager_mcp.validation import validate_access_clients, validate_access_items, validate_positive_id


def _redact_access_list(access_list: dict) -> dict:
    if not access_list.get("items"):
        return access_list
    return {
        **access_list,
        "items": [
            {**{key: value for key, value in item.items() if key != "hint"}, "password": ""}
            for item in access_list["items"]
        ],
    }


class AccessListTools:
    def __init__(self, client: NPMClient) -> None:
        self.client = client

    def list_access_lists(self) -> list[dict]:
        """List access lists configured in NPM. Use this to find IDs before fetching, updating, or deleting a list; use get_access_list for one list with its rules. This is read-only and does not expose stored passwords. Returns access-list objects with IDs and names."""
        return [_redact_access_list(item) for item in self.client.get("/nginx/access-lists")]

    def get_access_list(self, id: Annotated[StrictInt, Field(description="ID of the access list, from the matching list tool.")]) -> dict:
        """Fetch one access list by ID, including its client rules and basic-auth user metadata. Use this for detailed rules; use list_access_lists to discover IDs. NPM does not return stored item passwords, so password values cannot be read back. Returns the access-list object with name, clients, and user entries."""
        validate_positive_id(id)
        # NPM omits rules unless expanded.
        access_list = self.client.get(
            f"/nginx/access-lists/{id}", params={"expand": "items,clients"},
        )
        return _redact_access_list(access_list)

    def create_access_list(
        self,
        name: Annotated[str, Field(description="Human-readable name for this access list.")],
        satisfy_any: Annotated[bool, Field(description="Whether satisfying any configured access rule is sufficient.")] = False,
        pass_auth: Annotated[bool, Field(description="Whether NPM passes basic-auth credentials upstream.")] = False,
        clients: Annotated[Optional[list[dict]], Field(description="IP or network rules; each directive must be allow or deny.")] = None,
        items: Annotated[Optional[list[dict]], Field(description="Basic-auth users as username/password pairs; passwords are write-only in NPM.")] = None,
        dry_run: Annotated[bool, Field(description="When True, return the exact request preview without changing NPM.")] = False,
    ) -> dict:
        """Create an access list containing optional IP allow/deny rules and basic-auth users. Use this to define access controls for hosts; use update_access_list to change an existing list. NPM stores the rules and credentials, while blank passwords preserve the password of an existing username. Returns the created list object with its ID, name, and rules. Set dry_run=True to preview the exact request without changing NPM."""
        if not name.strip():
            raise ValueError("name must be non-empty")
        validated_clients = validate_access_clients(clients)
        validated_items = validate_access_items(items)
        payload = update_payload("access-lists", {}, {
            "name": name,
            "satisfy_any": satisfy_any,
            "pass_auth": pass_auth,
            "clients": validated_clients,
            "items": validated_items,
        })
        if dry_run:
            return dry_run_preview("POST", "/nginx/access-lists", _redact_access_list(payload))
        return _redact_access_list(self.client.post("/nginx/access-lists", json=payload))

    def update_access_list(
        self,
        id: Annotated[StrictInt, Field(description="ID of the access list, from the matching list tool.")],
        name: Annotated[Optional[str], Field(description="Human-readable name for this access list. For updates, omit to keep the current value.")] = None,
        satisfy_any: Annotated[Optional[bool], Field(description="Whether satisfying any configured access rule is sufficient. For updates, omit to keep the current value.")] = None,
        pass_auth: Annotated[Optional[bool], Field(description="Whether NPM passes basic-auth credentials upstream. For updates, omit to keep the current value.")] = None,
        clients: Annotated[Optional[list[dict]], Field(description="IP or network rules; each directive must be allow or deny. For updates, omit to keep the current value.")] = None,
        items: Annotated[Optional[list[dict]], Field(description="Basic-auth users as username/password pairs; passwords are write-only in NPM. For updates, omit to keep the current value.")] = None,
        dry_run: Annotated[bool, Field(description="When True, return the exact request preview without changing NPM.")] = False,
    ) -> dict:
        """Update writable fields on an existing access list by ID, including client rules and basic-auth users. Use this to edit access controls; use delete_access_list to remove a list. NPM receives the merged writable fields; blank passwords preserve the password of an existing username. Returns the updated list object with its name and rules. Set dry_run=True to preview the exact request without changing NPM."""
        validate_positive_id(id)
        if clients is not None:
            validate_access_clients(clients)
        with resource_update_lock("access-lists", id):
            existing = self.client.get(f"/nginx/access-lists/{id}")
            if "items" not in existing or "clients" not in existing:
                existing = self.get_access_list(id)
            existing = _redact_access_list(existing)
            if items is not None:
                validate_access_items(items, existing_users={item["username"] for item in existing.get("items", [])})
            updates = {
                k: v
                for k, v in {
                    "name": name,
                    "satisfy_any": satisfy_any,
                    "pass_auth": pass_auth,
                    "clients": clients,
                    "items": items,
                }.items()
                if v is not None
            }
            existing = update_payload("access-lists", existing, updates)
            if dry_run:
                return dry_run_preview("PUT", f"/nginx/access-lists/{id}", _redact_access_list(existing))
            return _redact_access_list(self.client.put(f"/nginx/access-lists/{id}", json=existing))

    def delete_access_list(self, id: Annotated[StrictInt, Field(description="ID of the access list, from the matching list tool.")], dry_run: Annotated[bool, Field(description="When True, return the exact request preview without changing NPM.")] = False, force: Annotated[bool, Field(description="Delete even if proxy hosts still use the access list.")] = False) -> bool | dict:
        """Permanently delete an access list by ID from NPM. Use update_access_list to retain the list and change its rules; confirm the ID with list_access_lists first. Refuses and returns {"ok": false, "used_by": [...]} while any proxy host uses the list, unless force=True. Deletion cannot be undone. Returns True on success. Set dry_run=True to preview the exact request without changing NPM."""
        validate_positive_id(id)
        if blocked := in_use_guard(find_usages(self.client, "access_list_id", id, types=("proxy_host",)), force):
            return blocked
        if dry_run:
            return dry_run_preview("DELETE", f"/nginx/access-lists/{id}")
        return self.client.delete(f"/nginx/access-lists/{id}")


def register_access_list_tools(mcp: FastMCP, client: NPMClient, *, read_only: bool = False) -> None:
    tools = AccessListTools(client)
    register_tools(mcp, (
        tools.list_access_lists,
        tools.get_access_list,
        tools.create_access_list,
        tools.update_access_list,
        tools.delete_access_list,
    ), read_only)
