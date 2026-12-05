"""Bounded, static framework parameter models; annotations are never evaluated."""

from __future__ import annotations

import ast
from collections.abc import Callable
from typing import Literal

Resolve = Callable[[ast.expr], str | None]
ParameterKind = Literal["network", "fastapi.request", "django.request", "caller"]
ROUTE_METHODS = {"get", "post", "put", "patch", "delete", "options", "head", "api_route"}
REQUEST_TYPES: dict[str, ParameterKind] = {
    "fastapi.Request": "fastapi.request",
    "starlette.requests.Request": "fastapi.request",
    "django.http.HttpRequest": "django.request",
    "django.http.request.HttpRequest": "django.request",
}
INPUT_MARKERS = {
    f"fastapi.{name}" for name in ("Query", "Path", "Body", "Header", "Cookie", "Form", "File")
}
DEPENDENCIES = {"fastapi.Depends", "fastapi.Security"}


def annotation_expr(node: ast.expr | None) -> ast.expr | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        try:
            return ast.parse(node.value, mode="eval").body
        except (SyntaxError, ValueError):
            return None
    return node


def parameter_kind(
    parameter: ast.arg, default: ast.expr | None, route: bool, resolve: Resolve
) -> ParameterKind:
    annotation = annotation_expr(parameter.annotation)
    metadata = [default] if default else []
    if (
        isinstance(annotation, ast.Subscript)
        and resolve(annotation.value) in {"typing.Annotated", "typing_extensions.Annotated"}
        and isinstance(annotation.slice, ast.Tuple)
    ):
        base, *extra = annotation.slice.elts
        annotation = annotation_expr(base)
        metadata.extend(extra)
    markers = {
        resolve(item.func) if isinstance(item, ast.Call) else resolve(item) for item in metadata
    }
    # Dependencies can produce any value; their results are not request provenance.
    if markers & (DEPENDENCIES | {"fastapi.dependency"}):
        return "caller"
    symbol = resolve(annotation) if annotation else None
    if symbol in REQUEST_TYPES:
        return REQUEST_TYPES[symbol]
    if not route:
        return "caller"
    if markers & (INPUT_MARKERS | {"fastapi.input"}):
        return "network"
    if isinstance(default, ast.Call):
        return "caller"
    if symbol == "pydantic.model":
        return "network"
    # Only infer ordinary scalar/unannotated query parameters. Custom types and
    # framework-injected objects need explicit markers rather than a name guess.
    if annotation is None and parameter.annotation is None and not isinstance(default, ast.Call):
        return "network"
    if symbol in {f"builtins.{name}" for name in ("str", "bytes", "int", "float", "bool")}:
        return "network"
    if isinstance(annotation, ast.BinOp) and isinstance(annotation.op, ast.BitOr):
        # Optional scalar inputs retain their request origin; this is not validation.
        for scalar, other in (
            (annotation.left, annotation.right),
            (annotation.right, annotation.left),
        ):
            if isinstance(other, ast.Constant) and other.value is None:
                if resolve(scalar) in {
                    f"builtins.{name}" for name in ("str", "bytes", "int", "float", "bool")
                }:
                    return "network"
    return "caller"


def is_fastapi_route(node: ast.FunctionDef | ast.AsyncFunctionDef, resolve: Resolve) -> bool:
    return any(
        isinstance(decorator, ast.Call)
        and resolve(decorator.func) in {f"fastapi.route_owner.{method}" for method in ROUTE_METHODS}
        for decorator in node.decorator_list
    )


def request_source(symbol: str | None) -> bool:
    if not symbol:
        return False
    for owner, attributes in (
        ("fastapi.request", {"query_params", "path_params", "headers", "cookies", "form", "json"}),
        ("django.request", {"GET", "POST", "body", "headers", "COOKIES"}),
    ):
        for attribute in attributes:
            base = f"{owner}.{attribute}"
            if symbol == base or symbol in {f"{base}.get", f"{base}.getlist"}:
                return True
    return symbol in {
        "fastapi.request.body",
        "fastapi.request.json",
        "fastapi.request.form",
        "django.request.read",
        "django.request.readline",
    }
