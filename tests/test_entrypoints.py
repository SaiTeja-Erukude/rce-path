from __future__ import annotations

import ast
import json

import pytest

from rce_path import ScanConfig, scan
from rce_path.flow import Analyzer


def analyze(code):
    return Analyzer(code, "web.py", ScanConfig()).analyze(ast.parse(code))


@pytest.mark.parametrize("owner", ["FastAPI", "APIRouter"])
@pytest.mark.parametrize("method", ["get", "post", "put", "patch", "delete", "api_route"])
def test_resolved_fastapi_routes(owner, method):
    code = (
        f"from fastapi import {owner} as Owner\napp = Owner()\nalias = app\n"
        f"@alias.{method}('/execute')\ndef view(code: str):\n    eval(code)\n"
    )
    findings, _ = analyze(code)
    assert len(findings) == 1
    finding = findings[0]
    assert finding.source_category == "network_request"
    assert finding.remote_reachability == "network_source_modeled"
    assert finding.evidence_tier == "static_path"
    assert finding.source.line == 5
    assert finding.steps[0].kind == "source"
    assert finding.steps[-1].kind == "sink"
    assert "Authentication and deployment exposure are unknown." in finding.assumptions


@pytest.mark.parametrize(
    "parameter",
    [
        "code",
        "code: str",
        "code: str | None = None",
        "code: 'str' = ''",
        "code: str = Query()",
        "code: str = Body(embed=True)",
        "code: Annotated[str, Body()]",
        "code: Annotated[str, Header()]",
        "code: Annotated[str, Cookie()]",
        "code: Annotated[str, Path()]",
        "code: Annotated[str, Form()]",
        "code: Annotated[bytes, File()]",
        "code: 'Annotated[str, Body()]'",
        "code: Payload",
    ],
)
def test_fastapi_parameter_and_body_sources(parameter):
    code = (
        "from fastapi import FastAPI, Query, Path, Body, Header, Cookie, Form, File\n"
        "from typing import Annotated\nfrom pydantic import BaseModel\n"
        "class Payload(BaseModel):\n    code: str\napp = FastAPI()\n"
        f"@app.post('/execute')\nasync def view({parameter}):\n    eval(code)\n"
    )
    findings, _ = analyze(code)
    assert {f.source_category for f in findings} == {"network_request"}


@pytest.mark.parametrize(
    "parameter",
    [
        "code: str = Depends(provider)",
        "code: str = Security(provider)",
        "code: Annotated[str, Depends(provider)]",
        "code: Annotated[str, Security(provider)]",
        "code: Response",
        "code: str = dependency",
        "code: str = unknown_default()",
    ],
)
def test_fastapi_injected_or_unresolved_values_are_caller_controlled(parameter):
    code = (
        "from fastapi import FastAPI, Depends, Security, Response\n"
        "from typing import Annotated\ndependency = Depends(provider)\napp = FastAPI()\n"
        f"@app.get('/')\ndef view({parameter}):\n    eval(code)\n"
    )
    findings, _ = analyze(code)
    assert {f.source_category for f in findings} == {"caller_parameter"}


@pytest.mark.parametrize(
    "setup,decorator",
    [
        ("app = mystery()", "@app.get('/')"),
        ("app = FastAPI()\napp = mystery()", "@app.get('/')"),
        ("app = FastAPI()", "@app.on_event('startup')"),
        ("app = FastAPI()", ""),
    ],
)
def test_unresolved_or_non_route_decorators(setup, decorator):
    findings, _ = analyze(
        f"from fastapi import FastAPI\n{setup}\n{decorator}\ndef view(code: str):\n    eval(code)\n"
    )
    assert {f.source_category for f in findings} == {"caller_parameter"}


@pytest.mark.parametrize(
    "request_type,expression",
    [
        ("fastapi.Request", "request.query_params['code']"),
        ("fastapi.Request", "request.query_params.get('code')"),
        ("fastapi.Request", "request.path_params['code']"),
        ("fastapi.Request", "request.headers.get('code')"),
        ("fastapi.Request", "request.cookies.get('code')"),
        ("fastapi.Request", "await request.body()"),
        ("fastapi.Request", "(await request.json())['code']"),
        ("starlette.requests.Request", "(await request.form()).get('code')"),
        ("django.http.HttpRequest", "request.GET['code']"),
        ("django.http.HttpRequest", "request.POST.get('code')"),
        ("django.http.HttpRequest", "request.GET.getlist('code')"),
        ("django.http.HttpRequest", "request.body"),
        ("django.http.HttpRequest", "request.headers.get('code')"),
        ("django.http.HttpRequest", "request.COOKIES.get('code')"),
        ("django.http.HttpRequest", "request.read()"),
    ],
)
def test_typed_request_apis(request_type, expression):
    module, name = request_type.rsplit(".", 1)
    findings, _ = analyze(
        f"from {module} import {name} as RequestType\n"
        f"async def view(request: 'RequestType'):\n    eval({expression})\n"
    )
    assert len(findings) == 1
    assert findings[0].source_category == "network_request"


def test_request_collection_alias_preserves_provenance():
    findings, _ = analyze(
        "from django.http import HttpRequest\ndef view(request: HttpRequest):\n"
        "    query = request.GET\n    eval(query.get('code'))\n"
    )
    assert findings[0].source_category == "network_request"
    assert any(step.kind == "assignment" for step in findings[0].steps)


def test_untyped_request_name_does_not_imply_network():
    findings, _ = analyze("def view(request):\n    eval(request.GET['code'])\n")
    assert findings[0].source_category == "caller_parameter"


def test_request_reassignment_and_non_request_properties():
    findings, _ = analyze(
        "from fastapi import Request\ndef view(request: Request, local):\n"
        "    eval(request.state.code)\n    request = local\n"
        "    eval(request.query_params['code'])\n"
    )
    assert [f.source_category for f in findings] == ["unknown", "caller_parameter"]


def test_route_source_reassignment_kills_origin():
    findings, _ = analyze(
        "from fastapi import FastAPI\napp = FastAPI()\n@app.get('/')\n"
        "def view(code: str):\n    code = '1+1'\n    eval(code)\n"
    )
    assert findings == []


@pytest.mark.parametrize(
    "before,after,category",
    [("FastAPI()", "mystery()", "network_request"), ("mystery()", "FastAPI()", "caller_parameter")],
)
def test_route_models_use_definition_time_bindings(before, after, category):
    findings, _ = analyze(
        f"from fastapi import FastAPI\napp = {before}\n@app.get('/')\n"
        f"def view(code: str):\n    eval(code)\napp = {after}\n"
    )
    assert {f.source_category for f in findings} == {category}


def test_request_annotation_uses_definition_time_binding():
    findings, _ = analyze(
        "from django.http import HttpRequest as Request\n"
        "def view(request: Request):\n    eval(request.GET['code'])\nRequest = other\n"
    )
    assert {f.source_category for f in findings} == {"network_request"}


def test_entrypoint_scan_and_exports_never_import_frameworks_or_target(tmp_path):
    marker = tmp_path / "executed"
    (tmp_path / "web.py").write_text(
        f"open({str(marker)!r}, 'w').write('executed')\n"
        "from fastapi import FastAPI, Body\napp = FastAPI()\n@app.post('/')\n"
        "def view(code: str = Body()):\n    eval(code)\n"
    )
    report = scan(tmp_path)
    assert report.status == "completed", report.diagnostics
    assert len(report.findings) == 1
    assert json.loads(report.to_json())["findings"][0]["source_category"] == "network_request"
    assert "network_source_modeled" in report.to_markdown()
    assert not marker.exists()
