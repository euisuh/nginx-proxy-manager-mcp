from collections.abc import Callable, Iterable
from inspect import get_annotations
from typing import Annotated, Any, get_args, get_origin

from fastmcp import FastMCP
from fastmcp.exceptions import ToolError
from fastmcp.tools import FunctionTool, ToolResult
from pydantic import ValidationError
from pydantic.fields import FieldInfo


from nginx_proxy_manager_mcp.npm_client import omit_fields


class NPMTool(FunctionTool):
    async def run(self, arguments: dict[str, Any]) -> ToolResult:
        try:
            return await super().run(arguments)
        except ValidationError as exc:
            errors = exc.errors(include_input=False, include_context=False, include_url=False)
            fields = self.parameters.get("properties", {})
            details = [
                f"{field}: {error['msg']}" if (field := next(iter(error["loc"]), None)) in fields
                else error["msg"]
                for error in errors
            ]
        # Raise outside the except block so the original exception never reaches logging.
        raise ToolError("Invalid tool arguments: " + "; ".join(details))

    def convert_result(self, raw_value: Any) -> ToolResult:
        return super().convert_result(omit_fields(raw_value, {"advanced_config", "nginx_err"}))


def register_tools(mcp: FastMCP, tools: Iterable[Callable], read_only: bool) -> None:
    for tool in tools:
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
