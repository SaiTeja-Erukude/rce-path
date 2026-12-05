"""Data-only sink rules, separated from symbol and flow analysis for later rule packs."""

from __future__ import annotations

import ast
from dataclasses import dataclass

from .processes import PROCESS_NAMES


@dataclass(frozen=True)
class SinkRule:
    id: str
    names: tuple[str, ...]
    argument_position: int
    argument_names: tuple[str, ...]
    impact: str
    requires_shell: bool = False
    serialization: bool = False


SINK_RULES = (
    SinkRule(
        "subprocess.executable",
        PROCESS_NAMES,
        0,
        ("args",),
        "Potential execution of an attacker-selected program",
    ),
    SinkRule(
        "subprocess.interpreter",
        PROCESS_NAMES,
        0,
        ("args",),
        "Potential code execution through an explicit interpreter",
    ),
    SinkRule(
        "pickle.load",
        ("pickle.load", "pickle.loads", "_pickle.load", "_pickle.loads"),
        0,
        ("file", "data"),
        "Potential code execution during deserialization",
        serialization=True,
    ),
    SinkRule(
        "yaml.load",
        (
            "yaml.load",
            "yaml.load_all",
            "yaml.unsafe_load",
            "yaml.unsafe_load_all",
            "yaml.full_load",
            "yaml.full_load_all",
        ),
        0,
        ("stream",),
        "Potential code execution during YAML deserialization",
        serialization=True,
    ),
    SinkRule(
        "torch.load",
        ("torch.load",),
        0,
        ("f",),
        "Potential code execution during checkpoint loading",
        serialization=True,
    ),
    SinkRule("python.eval", ("builtins.eval",), 0, ("source",), "Potential code execution"),
    SinkRule(
        "python.exec", ("builtins.exec",), 0, ("source", "object"), "Potential code execution"
    ),
    SinkRule("os.system", ("os.system",), 0, ("command",), "Potential command injection"),
    SinkRule("os.popen", ("os.popen",), 0, ("cmd",), "Potential command injection"),
    SinkRule(
        "subprocess.shell",
        tuple(
            f"subprocess.{name}"
            for name in (
                "run",
                "call",
                "check_call",
                "check_output",
                "Popen",
                "getoutput",
                "getstatusoutput",
            )
        ),
        0,
        ("args", "cmd"),
        "Potential command injection",
        True,
    ),
)


def argument(call: ast.Call, rule: SinkRule) -> ast.expr | None:
    if len(call.args) > rule.argument_position:
        node = call.args[rule.argument_position]
        return None if isinstance(node, ast.Starred) else node
    return next((kw.value for kw in call.keywords if kw.arg in rule.argument_names), None)


def shell_argument(call: ast.Call, symbol: str) -> ast.expr | None:
    keyword = next((kw.value for kw in call.keywords if kw.arg == "shell"), None)
    # Popen permits positional shell in position 8; wrappers accept shell only via kwargs.
    if keyword is None and symbol == "subprocess.Popen" and len(call.args) > 8:
        return call.args[8]
    return keyword
