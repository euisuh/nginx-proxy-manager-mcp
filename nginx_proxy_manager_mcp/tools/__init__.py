import os
from collections.abc import Callable, Iterable
from fnmatch import fnmatchcase
from inspect import get_annotations
from typing import Annotated, Any, get_args, get_origin

from fastmcp import FastMCP
from fastmcp.exceptions import ToolError
from fastmcp.tools import FunctionTool, ToolResult
from pydantic import ValidationError
from pydantic.fields import FieldInfo


from nginx_proxy_manager_mcp.npm_client import omit_fields


def _strip_advanced_config(value: Any, preview: bool = False) -> Any:
    """Drop advanced_config; in dry-run previews show "<hidden: N bytes>" so the request stays honest."""
    if isinstance(value, dict):
        preview = preview or value.get("dry_run") is True
        out = {}
        for key, item in value.items():
            if key.lower() != "advanced_config":
                out[key] = _strip_advanced_config(item, preview)
            elif preview and isinstance(item, str) and item:
                out[key] = f"<hidden: {len(item.encode())} bytes>"
        return out
    if isinstance(value, list):
        return [_strip_advanced_config(item, preview) for item in value]
    return value


class NPMTool(FunctionTool):
    async def run(self, arguments: dict[str, Any]) -> ToolResult:
        try:
            return await super().run(arguments)
        except Exception as exc:
            # FastMCP 4 wraps pydantic errors (argument and body) with the raw input
            # in the message; the original is kept as __cause__.
            cause = exc if isinstance(exc, ValidationError) else exc.__cause__
            if not isinstance(cause, ValidationError):
                raise
            errors = cause.errors(include_input=False, include_context=False, include_url=False)
            fields = self.parameters.get("properties", {})
            details = [
                f"{field}: {error['msg']}" if (field := next(iter(error["loc"]), None)) in fields
                else error["msg"]
                for error in errors
            ]
        # Raise outside the except block so the original exception never reaches logging.
        raise ToolError("Invalid tool arguments: " + "; ".join(details))

    def convert_result(self, raw_value: Any) -> ToolResult:
        clean = _strip_advanced_config(omit_fields(raw_value, {"nginx_err"}))
        # NPM saves the row and returns 200 even when `nginx -t` rejects it; surface that.
        if (
            self.name.startswith(("create_", "update_", "enable_"))
            and isinstance(clean, dict)
            and isinstance(clean.get("meta"), dict)
            and clean["meta"].get("nginx_online") in (False, 0)
        ):
            clean = {
                "ok": False,
                "error": "NPM saved the change but the Nginx config test failed; the host is offline",
                "host": clean,
            }
        return super().convert_result(clean)


def register_tools(mcp: FastMCP, tools: Iterable[Callable], read_only: bool) -> None:
    disabled = [p.strip() for p in os.environ.get("NPM_DISABLED_TOOLS", "").split(",") if p.strip()]
    for tool in tools:
        if any(fnmatchcase(tool.__name__, pattern) for pattern in disabled):
            continue
        if not read_only or tool.__name__.startswith(("list_", "get_", "find_")):
            registered = NPMTool.from_function(tool)
            properties = registered.parameters.get("properties", {})
            # Python 3.10 can nest nullable Field descriptions below the property.
            for name, annotation in get_annotations(tool, eval_str=True).items():
                if name in properties and get_origin(annotation) is Annotated:
                    for field in get_args(annotation)[1:]:
                        if isinstance(field, FieldInfo) and field.description:
                            properties[name].setdefault("description", field.description)
            mcp.local_provider.add_tool(registered)
