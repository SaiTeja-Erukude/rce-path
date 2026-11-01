from __future__ import annotations

import ast
import json
import time

import pytest

from rce_path import ScanConfig, ScanReport, scan
from rce_path.dependencies import Declaration, DependencyContext, collect_dependencies
from rce_path.flow import Analyzer
from rce_path.llm.contract import EvidenceBundle


def context(name, specifier, **kwargs):
    return DependencyContext(
        declarations={
            name: (Declaration(specifier=specifier, origin="requirements.txt:1", **kwargs),)
        }
    )


def analyze(body, dependencies=None, imports="import pickle\nimport yaml\nimport torch\n"):
    code = imports + "def f(x, loader, flag, options):\n" + body
    return Analyzer(code, "target.py", ScanConfig(), dependencies).analyze(ast.parse(code))


@pytest.mark.parametrize(
    "imports,expression,rule",
    [
        ("import pickle", "pickle.loads(x)", "pickle.load"),
        ("import pickle as p", "p.load(x)", "pickle.load"),
        ("from pickle import loads as unpack", "unpack(data=x)", "pickle.load"),
        ("from _pickle import load", "load(file=x)", "pickle.load"),
        ("import yaml as y", "y.load(x, Loader=y.UnsafeLoader)", "yaml.load"),
        ("from yaml import load, CLoader as L", "load(x, L)", "yaml.load"),
        ("import yaml", "yaml.unsafe_load_all(stream=x)", "yaml.load"),
        ("from torch import load as restore", "restore(f=x, weights_only=False)", "torch.load"),
    ],
)
def test_aliases_keyword_arguments_and_provenance(imports, expression, rule):
    findings, _ = analyze(f"    data = x\n    {expression}\n", imports=imports + "\n")
    assert len(findings) == 1
    finding = findings[0]
    assert finding.rule_id == rule
    assert finding.source_category == "caller_parameter"
    assert finding.remote_reachability == "caller_controlled_only"
    assert finding.evidence_tier == "static_path"
    assert finding.steps[0].kind == "source"
    assert finding.steps[-1].kind == "sink"
    assert finding.location.line == 4
    assert finding.assumptions


@pytest.mark.parametrize(
    "loader",
    ["SafeLoader", "CSafeLoader", "BaseLoader", "CBaseLoader"],
)
def test_yaml_safe_loader_controls(loader):
    findings, _ = analyze(f"    yaml.load(x, Loader=yaml.{loader})\n")
    assert findings == []


@pytest.mark.parametrize("call", ["safe_load", "safe_load_all"])
def test_yaml_safe_api_controls(call):
    findings, _ = analyze(f"    yaml.{call}(x)\n")
    assert findings == []


@pytest.mark.parametrize(
    "expression,version,expected,uncertain",
    [
        ("yaml.load(x, Loader=yaml.Loader)", ">=6", True, False),
        ("yaml.load_all(x, Loader=yaml.CUnsafeLoader)", "==6.0", True, False),
        ("yaml.full_load(x)", "==5.3.1", True, False),
        ("yaml.load(x, yaml.CFullLoader)", "==5.4", False, False),
        ("yaml.full_load_all(x)", ">=5.4,<7", False, False),
        ("yaml.load(x, yaml.FullLoader)", ">=5.1", True, True),
        ("yaml.full_load(x)", "", True, True),
        ("yaml.load(x)", "==3.13", True, True),
        ("yaml.load(x)", "==5.3.1", True, True),
        ("yaml.load(x)", "==5.4.1", False, False),
        ("yaml.load(x)", ">=6", False, False),
        ("yaml.load(x, Loader=None)", "==6.0", False, False),
        ("yaml.load(x)", "", True, True),
        ("yaml.load(x, loader)", ">=6", True, True),
        ("yaml.load(x, **options)", ">=6", True, True),
    ],
)
def test_yaml_loader_and_version_conditions(expression, version, expected, uncertain):
    findings, diagnostics = analyze(f"    {expression}\n", context("pyyaml", version))
    assert bool(findings) is expected
    assert any(d.code == "deserialization_uncertainty" for d in diagnostics) is uncertain
    if findings:
        assert version in findings[0].dependencies["pyyaml"]
        assert "requirements.txt:1" in findings[0].dependencies["pyyaml"]
    if expression == "yaml.load(x)" and version == ">=6":
        assert any(d.code == "invalid_deserialization_call" for d in diagnostics)


@pytest.mark.parametrize(
    "arguments,version,expected,uncertain",
    [
        ("weights_only=False", ">=2.6", True, False),
        ("weights_only=True", "==2.6.0", False, False),
        ("weights_only=True", "==2.5.1", True, False),
        ("weights_only=True", "", True, True),
        ("", "==2.5.1", True, False),
        ("", ">=2.6", False, False),
        ("", ">=2.0", True, True),
        ("", "", True, True),
        ("weights_only=None", "==2.6.0", False, False),
        ("weights_only=flag", ">=2.6", True, True),
        ("weights_only=1", ">=2.6", True, True),
        ("pickle_module=pickle", ">=2.6", True, False),
        ("pickle_module=None", ">=2.6", False, False),
        ("pickle_module=loader", ">=2.6", True, True),
        ("weights_only=True, pickle_module=loader", ">=2.6", True, True),
        ("**options", ">=2.6", True, True),
    ],
)
def test_torch_effective_settings(arguments, version, expected, uncertain):
    findings, diagnostics = analyze(f"    torch.load(x, {arguments})\n", context("torch", version))
    assert bool(findings) is expected
    assert any(d.code == "deserialization_uncertainty" for d in diagnostics) is uncertain
    if findings:
        assert "installed version unverified" in findings[0].dependencies["torch"]


def test_positional_pickle_module_and_assignment_options():
    findings, _ = analyze(
        "    custom = pickle\n    torch.load(x, None, custom)\n", context("torch", ">=2.6")
    )
    assert len(findings) == 1
    assert "explicit pickle_module" in findings[0].assumptions[-1]
    findings, _ = analyze(
        "    restricted = True\n    torch.load(x, weights_only=restricted)\n",
        context("torch", ">=2.6"),
    )
    assert findings == []


def test_branch_loader_join_is_uncertain_instead_of_safe():
    findings, diagnostics = analyze(
        "    if flag:\n        selected = yaml.SafeLoader\n"
        "    else:\n        selected = yaml.UnsafeLoader\n    yaml.load(x, selected)\n"
    )
    assert findings
    assert any(d.code == "deserialization_uncertainty" for d in diagnostics)


def test_unknown_return_is_not_invented_and_network_origin_is_preserved():
    findings, _ = analyze("    pickle.loads(transform(x))\n")
    assert findings[0].evidence_tier == "sink_only"
    assert findings[0].unresolved_edges[-1].kind == "unresolved_call"
    findings, _ = analyze(
        "    pickle.loads(request.data)\n", imports="import pickle\nfrom flask import request\n"
    )
    assert findings[0].remote_reachability == "network_source_modeled"


def test_literal_paths_do_not_prove_artifact_content_is_safe():
    findings, _ = analyze("    torch.load('checkpoint.pt', weights_only=False)\n")
    assert findings[0].evidence_tier == "sink_only"
    assert findings[0].source_category == "unknown"
    assert any("path alone" in note for note in findings[0].assumptions)
    findings, _ = analyze("    pickle.load(open('payload.pkl', 'rb'))\n")
    assert findings[0].evidence_tier == "sink_only"


def test_shadowed_deserializers_are_not_sinks():
    findings, _ = analyze(
        "    pickle = x\n    pickle.loads(x)\n    yaml = x\n    yaml.unsafe_load(x)\n"
        "    torch = x\n    torch.load(x, weights_only=False)\n"
    )
    assert findings == []


@pytest.mark.parametrize(
    "specifier,side",
    [
        ("==2.5.1", "older"),
        ("==2.6.0+cpu", "newer"),
        (">=2.6", "newer"),
        (">2.6", "newer"),
        ("<=2.5.1", "older"),
        ("<2.6", "older"),
        ("<=2.6", "unknown"),
        (">=2.5,<3", "unknown"),
        ("~=2.5.0", "older"),
        ("~=2.6.0", "newer"),
        ("~=2.5", "unknown"),
        ("==2.5.*", "older"),
        ("==2.*", "unknown"),
        ("==2.6.*", "newer"),
        (">=2.6,<2.5", "unknown"),
        ("==2.5,==2.6", "unknown"),
        ("==2.6,!=2.6", "unknown"),
        ("!=2.5", "unknown"),
        ("==2.6.0rc1", "unknown"),
        (">=2.6rc1", "unknown"),
    ],
)
def test_version_constraints_do_not_assume_a_single_runtime(specifier, side):
    assert context("torch", specifier).side("torch", "2.6.0") == side


@pytest.mark.parametrize("kwargs", [{"conditional": True}, {"opaque": True}])
def test_conditional_or_direct_reference_versions_remain_uncertain(kwargs):
    assert context("torch", ">=2.6", **kwargs).side("torch", "2.6.0") == "unknown"


def test_manifest_provenance_reaches_worker_reports_and_ai(tmp_path):
    (tmp_path / "pyproject.toml").write_text(
        '[project]\ndependencies = ["torch==2.5.1", "PyYAML==5.3.1"]\n'
    )
    (tmp_path / "view.py").write_text(
        "from flask import request\nimport yaml\nimport torch\n"
        "def view():\n    yaml.full_load(request.data)\n    torch.load(request.args['path'])\n"
    )
    report = scan(tmp_path)
    assert report.status == "completed", report.diagnostics
    assert {f.rule_id for f in report.findings} == {"yaml.load", "torch.load"}
    assert "pyproject.toml" in report.content_hashes
    assert report.analyzed_files == 1
    for finding in report.findings:
        assert finding.source_category == "network_request"
        assert "pyproject.toml:project.dependencies" in next(iter(finding.dependencies.values()))
        assert EvidenceBundle.from_finding(finding, "hash").dependencies == finding.dependencies
    assert "Dependency evidence:" in report.to_markdown()
    assert ScanReport.model_validate_json(report.to_json()) == report


def test_requirements_conflicts_markers_and_includes(tmp_path):
    (tmp_path / "pyproject.toml").write_text('[project]\ndependencies = ["torch==2.6.0"]\n')
    requirement_file = tmp_path / "requirements.txt"
    requirement_file.write_text("torch==2.5.1\nPyYAML==6.0; python_version > '3.10'\n")
    dependencies, diagnostics, _ = collect_dependencies(tmp_path, 64_000, time.monotonic() + 10)
    assert not diagnostics
    assert dependencies.side("torch", "2.6.0") == "unknown"
    assert dependencies.side("pyyaml", "5.4") == "unknown"
    requirement_file.write_text("-r private-requirements.txt\ntorch==2.6.0\n")
    dependencies, diagnostics, _ = collect_dependencies(tmp_path, 64_000, time.monotonic() + 10)
    assert dependencies.side("torch", "2.6.0") == "unknown"
    assert diagnostics[0].code == "dependency_context_incomplete"


@pytest.mark.parametrize(
    "metadata",
    ["invalid [", '[project]\ndependencies = "torch==2.6"', "[project]\ndynamic = 3"],
)
def test_invalid_metadata_does_not_create_clean_scan(tmp_path, metadata):
    (tmp_path / "pyproject.toml").write_text(metadata)
    (tmp_path / "target.py").write_text("import torch\ntorch.load('checkpoint.pt')\n")
    report = scan(tmp_path)
    assert report.status == "incomplete"
    assert len(report.findings) == 1
    assert any(d.code == "dependency_context_incomplete" for d in report.diagnostics)


def test_optional_dependencies_do_not_establish_active_version(tmp_path):
    (tmp_path / "pyproject.toml").write_text(
        '[project.optional-dependencies]\nml = ["torch>=2.6"]\n'
    )
    dependencies, _, _ = collect_dependencies(tmp_path, 64_000, time.monotonic() + 10)
    assert dependencies.side("torch", "2.6.0") == "unknown"
    assert "conditional" in dependencies.provenance("torch")


def test_target_and_serialized_artifact_are_never_executed(tmp_path):
    marker = tmp_path / "executed"
    # Invalid artifacts intentionally remain data; do not create executable payloads.
    (tmp_path / "payload.pkl").write_bytes(b"not a pickle")
    (tmp_path / "checkpoint.pt").write_bytes(b"not a checkpoint")
    (tmp_path / "target.py").write_text(
        f"from pathlib import Path\nPath({str(marker)!r}).write_text('executed')\n"
        "import pickle\nimport yaml\nimport torch\n"
        "pickle.load(open('payload.pkl', 'rb'))\n"
        "yaml.unsafe_load('!!python/object:unknown {}')\n"
        "torch.load('checkpoint.pt', weights_only=False)\n"
    )
    report = scan(tmp_path)
    assert report.status == "completed", report.diagnostics
    assert {f.rule_id for f in report.findings} == {"pickle.load", "yaml.load", "torch.load"}
    assert not marker.exists()
    assert (tmp_path / "payload.pkl").read_bytes() == b"not a pickle"


def test_new_rules_can_be_selected_and_disabled(tmp_path):
    (tmp_path / "target.py").write_text(
        "import pickle\ndef f(x):\n    pickle.loads(x)\n    eval(x)\n"
    )
    report = scan(tmp_path, ScanConfig(rules=("pickle.load",)))
    assert {f.rule_id for f in report.findings} == {"pickle.load"}
    report = scan(tmp_path, ScanConfig(rules=("python.eval",)))
    assert {f.rule_id for f in report.findings} == {"python.eval"}
    assert json.loads(report.to_json())["enabled_rules"] == ["python.eval"]


def test_metadata_alone_does_not_count_as_analyzed_python(tmp_path):
    (tmp_path / "pyproject.toml").write_text('[project]\ndependencies = ["torch>=2.6"]\n')
    report = scan(tmp_path)
    assert report.status == "incomplete"
    assert report.analyzed_files == 0
    assert any(d.code == "no_sources" for d in report.diagnostics)


def test_patched_default_keeps_declared_version_assumption_visible(tmp_path):
    (tmp_path / "requirements.txt").write_text("torch>=2.6\n")
    (tmp_path / "target.py").write_text("import torch\ntorch.load('checkpoint.pt')\n")
    report = scan(tmp_path)
    assert report.status == "completed"
    assert not report.findings
    controls = [d for d in report.diagnostics if d.code == "deserialization_control"]
    assert controls and "installed version unverified" in controls[0].message
    assert "requirements.txt:1" in controls[0].message
