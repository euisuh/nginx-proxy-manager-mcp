from collections.abc import Callable, Iterable
from inspect import get_annotations
from typing import Annotated, get_args, get_origin

from fastmcp import FastMCP
from fastmcp.tools import FunctionTool
from pydantic.fields import FieldInfo


def register_tools(mcp: FastMCP, tools: Iterable[Callable], read_only: bool) -> None:
    for tool in tools:
        if not read_only or tool.__name__.startswith(("list_", "get_", "find_")):
            registered = FunctionTool.from_function(tool)
            properties = registered.parameters.get("properties", {})
            # Python 3.10 can nest nullable Field descriptions below the property.
            for name, annotation in get_annotations(tool, eval_str=True).items():
                if name in properties and get_origin(annotation) is Annotated:
                    for field in get_args(annotation)[1:]:
                        if isinstance(field, FieldInfo) and field.description:
                            properties[name].setdefault("description", field.description)
            mcp.local_provider.add_tool(registered)
