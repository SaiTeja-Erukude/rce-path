"""Version-aware sink conditions. No loader, checkpoint, or target code is run."""

from __future__ import annotations

import ast
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from .dependencies import DependencyContext


@dataclass(frozen=True)
class Setting:
    known: bool = False
    constant: Any = None
    symbol: str | None = None


@dataclass(frozen=True)
class Assessment:
    emit: bool = True
    assumptions: tuple[str, ...] = ()
    dependency: str | None = None
    uncertain: bool = False
    diagnostic: str | None = None


def assess(
    call: ast.Call,
    symbol: str,
    lookup: Callable[[ast.expr], Setting],
    dependencies: DependencyContext,
) -> Assessment:
    expanded = any(kw.arg is None for kw in call.keywords) or any(
        isinstance(arg, ast.Starred) for arg in call.args
    )

    def option(name: str, position: int | None = None) -> ast.expr | None:
        keyword = next((kw.value for kw in call.keywords if kw.arg == name), None)
        if keyword is not None:
            return keyword
        if position is not None and len(call.args) > position:
            return call.args[position]
        return None

    if symbol.startswith(("pickle.", "_pickle.")):
        return Assessment(
            assumptions=(
                "Unpickling may execute code; the serialized content must be attacker-controlled.",
                "A file path or file handle does not prove control of the serialized content.",
            )
        )
    if symbol.startswith("yaml."):
        base: tuple[str, ...] = (
            "Declared PyYAML versions are evidence, not proof of the installed runtime.",
            "Loader constructor customization and monkeypatching are not modeled.",
        )

        def yaml_result(
            note: str, *, emit: bool = True, uncertain: bool = False, diagnostic: str | None = None
        ) -> Assessment:
            return Assessment(emit, base + (note,), "pyyaml", uncertain, diagnostic)

        loader_node = option("Loader", 1)
        if symbol in {"yaml.unsafe_load", "yaml.unsafe_load_all"}:
            return yaml_result("The unsafe_load API selects UnsafeLoader.")
        loader: str | None
        if symbol in {"yaml.full_load", "yaml.full_load_all"}:
            loader = "yaml.FullLoader"
        elif loader_node is not None:
            setting = lookup(loader_node)
            loader = setting.symbol
            if setting.known and setting.constant is None:
                loader = None
        else:
            loader = None
        if loader in {"yaml.SafeLoader", "yaml.CSafeLoader", "yaml.BaseLoader", "yaml.CBaseLoader"}:
            return yaml_result(
                "This builtin loader does not construct arbitrary Python objects.", emit=False
            )
        if loader in {"yaml.Loader", "yaml.CLoader", "yaml.UnsafeLoader", "yaml.CUnsafeLoader"}:
            return yaml_result(f"{loader} permits Python object construction.")
        if loader in {"yaml.FullLoader", "yaml.CFullLoader"}:
            side = dependencies.side("pyyaml", "5.4")
            if side == "newer":
                return yaml_result(
                    "Declared PyYAML >=5.4 excludes the modeled FullLoader execution chain.",
                    emit=False,
                )
            return yaml_result(
                "FullLoader execution behavior depends on PyYAML versions before 5.4."
                if side == "older"
                else "FullLoader version is unknown or spans the 5.4 fix; execution behavior is uncertain.",
                uncertain=side == "unknown",
            )
        # Loader omission and explicit None were version-dependent before PyYAML 6.
        omitted = loader_node is None and not expanded
        explicit_none = (
            loader_node is not None
            and lookup(loader_node).known
            and lookup(loader_node).constant is None
        )
        if omitted or explicit_none:
            modern = dependencies.side("pyyaml", "6.0")
            if modern == "newer":
                return yaml_result(
                    "PyYAML >=6 requires a callable Loader; this call would fail.",
                    emit=False,
                    diagnostic="invalid_deserialization_call",
                )
            if dependencies.side("pyyaml", "5.4") == "newer":
                return yaml_result(
                    "The declared versions use the patched default or require Loader.", emit=False
                )
            return yaml_result(
                "The default YAML loader is version-dependent; no unsafe default is assumed.",
                uncertain=True,
            )
        return yaml_result(
            "The YAML Loader is dynamic, custom, or supplied by expanded arguments; behavior is unknown.",
            uncertain=True,
        )
    if symbol == "torch.load":
        base = (
            "Declared torch versions are evidence, not proof of the installed runtime.",
            "The artifact content must be attacker-controlled; controlling a path alone is insufficient.",
            "Runtime environment overrides, custom safe globals, and TorchScript dispatch are not modeled.",
        )

        def torch_result(
            note: str, *, emit: bool = True, uncertain: bool = False, diagnostic: str | None = None
        ) -> Assessment:
            return Assessment(emit, base + (note,), "torch", uncertain, diagnostic)

        weights_node = option("weights_only")
        weights = lookup(weights_node) if weights_node is not None else Setting()
        pickle_node = option("pickle_module", 2)
        pickle_setting = lookup(pickle_node) if pickle_node is not None else Setting(True, None)
        custom_pickle = pickle_node is not None and not (
            pickle_setting.known and pickle_setting.constant is None
        )
        if weights.known and weights.constant is False:
            return torch_result("weights_only=False enables unrestricted pickle deserialization.")
        side = dependencies.side("torch", "2.6.0")
        if weights.known and weights.constant is True:
            if custom_pickle:
                return torch_result(
                    "weights_only=True with a custom pickle_module is unsupported or invalid; runtime behavior needs review.",
                    uncertain=True,
                )
            if side == "newer":
                return torch_result(
                    "weights_only=True uses the restricted unpickler in the declared patched versions.",
                    emit=False,
                )
            return torch_result(
                "Declared pre-2.6 torch may be affected by the weights_only bypass (GHSA-53q9-r3pm-6pq6)."
                if side == "older"
                else "weights_only=True is restricted, but the version and applicability of GHSA-53q9-r3pm-6pq6 are unknown.",
                uncertain=side == "unknown",
            )
        if weights_node is not None and not (weights.known and weights.constant is None):
            return torch_result(
                "weights_only is dynamic or not a modeled boolean; deserializer behavior is uncertain.",
                uncertain=True,
            )
        if expanded:
            return torch_result(
                "Expanded arguments can change weights_only or pickle_module; behavior is uncertain.",
                uncertain=True,
            )
        if custom_pickle:
            if pickle_setting.symbol:
                return torch_result(
                    "An explicit pickle_module selects custom/unrestricted unpickling when weights_only is omitted."
                )
            return torch_result(
                "pickle_module is dynamic; its implementation and effective default are uncertain.",
                uncertain=True,
            )
        if side == "newer":
            return torch_result(
                "Declared torch >=2.6 defaults to weights_only=True without a custom pickle_module.",
                emit=False,
            )
        if side == "older":
            return torch_result(
                "Declared torch <2.6 defaults to unrestricted pickle deserialization."
            )
        return torch_result(
            "The torch version/default is unknown or crosses 2.6; no unsafe default is assumed.",
            uncertain=True,
        )
    return Assessment()
