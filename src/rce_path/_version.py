"""Resolve the release version from project or installed distribution metadata."""

from __future__ import annotations

import tomllib
from importlib.metadata import version
from pathlib import Path


def _get_version() -> str:
    module = Path(__file__).resolve()
    project_file = module.parents[2] / "pyproject.toml"
    # Editable installs and direct source imports must reflect the checkout,
    # even when an older distribution's metadata is present in the environment.
    if module.parent.parent.name == "src" and project_file.is_file():
        with project_file.open("rb") as stream:
            project = tomllib.load(stream)["project"]
        if project["name"] == "rce-path":
            release_version = project["version"]
            if not isinstance(release_version, str):
                raise ValueError("project.version must be a string")
            return release_version
    return version("rce-path")


__version__ = _get_version()
