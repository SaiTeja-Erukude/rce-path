from __future__ import annotations

import ast
import json

import pytest

from rce_path import ScanConfig, scan
from rce_path.cli import main
from rce_path.flow import Analyzer


def analyze(body, config=None):
    code = "import subprocess\nimport sys\ndef f(x, flag, options):\n" + body
    return Analyzer(code, "process.py", config or ScanConfig()).analyze(ast.parse(code))


@pytest.mark.parametrize("api", ["run", "call", "check_call", "check_output", "Popen"])
@pytest.mark.parametrize("argument", ["x", "[x, '--version']", "args=[x]"])
def test_attacker_selected_executable(api, argument):
    findings, _ = analyze(f"    subprocess.{api}({argument}, shell=False)\n")
    assert len(findings) == 1
    assert findings[0].rule_id == "subprocess.executable"
    assert findings[0].source_category == "caller_parameter"
    assert findings[0].remote_reachability == "caller_controlled_only"


@pytest.mark.parametrize(
    "argv",
    [
        "['python', '-c', x]",
        "['python3.13', '-I', '-c', x]",
        "[sys.executable, '-c', x]",
        "['python', '-m', x]",
        "['python', x]",
        "['python', '-W', 'ignore', '-X', 'dev', '-c', x]",
        "['/bin/sh', '-c', x]",
        "['bash', '-lc', x]",
        "['zsh', '--', x]",
        "['cmd.exe', '/d', '/c', x]",
        "['cmd', '/c', 'echo', x]",
        "['powershell.exe', '-NoProfile', '-Command', x]",
        "['pwsh', '-EncodedCommand', x]",
        "['pwsh', '-File', x]",
        "('python', '-c', x)",
    ],
)
def test_explicit_interpreter_execution(argv):
    findings, _ = analyze(f"    subprocess.run({argv})\n")
    assert len(findings) == 1
    assert findings[0].rule_id == "subprocess.interpreter"
    assert findings[0].source_category == "caller_parameter"
    assert findings[0].steps[-1].kind == "sink"
    assert findings[0].location.line == 4


@pytest.mark.parametrize(
    "argv",
    [
        "['echo', x]",
        "['python', '-c', 'print(1)', x]",
        "['python', 'trusted.py', x]",
        "['/bin/sh', '-c', 'echo hello', x]",
        "['sh', 'trusted.sh', x]",
        "['python', '-m', 'trusted_module', x]",
        "['python', '-c', 'print(1)']",
        "['echo', 'hello']",
        "[]",
    ],
)
def test_ordinary_arguments_and_literal_code_are_negative_controls(argv):
    findings, _ = analyze(f"    subprocess.run({argv})\n")
    assert findings == []


@pytest.mark.parametrize(
    "invocation,rule",
    [
        ("subprocess.run(['echo'], executable=x)", "subprocess.executable"),
        ("subprocess.Popen(['echo'], -1, x)", "subprocess.executable"),
        ("subprocess.run(['fake', '-c', x], executable='/bin/sh')", "subprocess.interpreter"),
        ("subprocess.run(['python', '-c', x], executable=None)", "subprocess.interpreter"),
        ("subprocess.run([x], executable='echo')", None),
        ("subprocess.run(['python', '-c', x], executable='echo')", None),
    ],
)
def test_executable_override_semantics(invocation, rule):
    findings, _ = analyze(f"    {invocation}\n")
    assert {f.rule_id for f in findings} == ({rule} if rule else set())


def test_aliases_and_argv_assignment_keep_ordered_evidence():
    findings, _ = analyze(
        "    launch = subprocess.run\n    code = x\n"
        "    argv = ['python', '-c', code]\n    launch(argv)\n"
    )
    finding = findings[0]
    assert finding.rule_id == "subprocess.interpreter"
    assert finding.argument == "argv[2]"
    assert [step.kind for step in finding.steps] == [
        "source",
        "assignment",
        "expression",
        "assignment",
        "sink",
    ]


def test_reassignment_and_same_length_branch_joins():
    findings, _ = analyze(
        "    argv = ['echo', x]\n    if flag:\n        argv = ['python', '-c', x]\n"
        "    else:\n        argv = ['python', '-c', 'print(1)']\n    subprocess.run(argv)\n"
    )
    assert {f.rule_id for f in findings} == {"subprocess.interpreter"}
    assert all(f.conditions for f in findings)


def test_existing_argv_elements_keep_branch_conditions():
    findings, _ = analyze(
        "    argv = ['python', '-c', x]\n    if flag:\n        subprocess.run(argv)\n"
    )
    assert findings[0].conditions == ("if flag (line 5)",)
    assert any(step.kind == "condition" for step in findings[0].steps)


def test_container_mutation_discards_stale_argv_slots():
    findings, diagnostics = analyze(
        "    argv = ['echo', 'hello']\n    alias = argv\n    alias[0] = x\n"
        "    subprocess.run(argv)\n"
    )
    assert findings[0].evidence_tier == "sink_only"
    assert findings[0].unresolved_edges
    assert "unsupported_mutation" in {d.code for d in diagnostics}


@pytest.mark.parametrize("mutation", ["argv.append(x)", "mystery(argv, x)"])
def test_unknown_calls_invalidate_container_slots(mutation):
    findings, diagnostics = analyze(
        f"    argv = ['echo']\n    {mutation}\n    subprocess.run(argv)\n"
    )
    assert findings[0].evidence_tier == "sink_only"
    assert findings[0].unresolved_edges
    assert "unsupported_mutation" in {d.code for d in diagnostics}


def test_shadowed_process_module_is_not_a_sink():
    code = "def f(subprocess, x):\n    subprocess.run([x])\n"
    findings, _ = Analyzer(code, "shadow.py", ScanConfig()).analyze(ast.parse(code))
    assert findings == []


def test_global_argv_does_not_fabricate_cross_scope_origin():
    code = (
        "import subprocess\nargv = ['python', '-c', input()]\n"
        "def launch():\n    subprocess.run(argv)\n"
    )
    findings, _ = Analyzer(code, "global.py", ScanConfig()).analyze(ast.parse(code))
    assert len(findings) == 1
    assert findings[0].source_category == "unknown"
    assert findings[0].evidence_tier == "sink_only"


def test_unknown_interpreter_options_remain_explicitly_uncertain():
    findings, diagnostics = analyze("    subprocess.run(['python', '--unknown', x])\n")
    assert findings[0].rule_id == "subprocess.interpreter"
    assert any("Unresolved interpreter options" in a for a in findings[0].assumptions)
    assert "unsupported_process_execution" in {d.code for d in diagnostics}


def test_unknown_return_never_becomes_static_process_path():
    findings, _ = analyze("    subprocess.run(['python', '-c', mystery(x)])\n")
    assert findings[0].rule_id == "subprocess.interpreter"
    assert findings[0].evidence_tier == "sink_only"
    assert findings[0].unresolved_edges


def test_shell_enabled_and_unknown_shell_keep_existing_rule():
    for shell in ("True", "flag"):
        findings, _ = analyze(f"    subprocess.run(x, shell={shell})\n")
        assert {f.rule_id for f in findings} == {"subprocess.shell"}


@pytest.mark.parametrize("rule", ["subprocess.executable", "subprocess.interpreter"])
def test_rule_selection_is_independent_of_shell_rule(rule):
    findings, _ = analyze(
        "    subprocess.run([x])\n    subprocess.run(['python', '-c', x])\n",
        ScanConfig(rules=(rule,)),
    )
    assert {f.rule_id for f in findings} == {rule}


def test_network_to_interpreter_through_worker_exports_and_cli(tmp_path, capsys):
    (tmp_path / "web.py").write_text(
        "import subprocess\nfrom fastapi import FastAPI\napp = FastAPI()\n"
        "@app.get('/')\ndef view(code: str):\n    subprocess.run(['python', '-c', code])\n"
    )
    report = scan(tmp_path)
    assert report.status == "completed", report.diagnostics
    finding = report.findings[0]
    assert finding.rule_id == "subprocess.interpreter"
    assert finding.source_category == "network_request"
    assert json.loads(report.to_json())["findings"][0]["fingerprint"] == finding.fingerprint
    assert "subprocess.interpreter" in report.to_markdown()
    assert main(["scan", str(tmp_path), "--fail-on", "static-path"]) == 1
    assert json.loads(capsys.readouterr().out)["status"] == "completed"


def test_incomplete_process_scan_still_wins_over_findings_policy(tmp_path, capsys):
    (tmp_path / "bad.py").write_text("def broken(:\n")
    assert main(["scan", str(tmp_path), "--fail-on", "any"]) == 2
    assert json.loads(capsys.readouterr().out)["status"] == "incomplete"
