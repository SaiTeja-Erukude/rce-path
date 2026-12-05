from __future__ import annotations

import tomllib
from pathlib import Path

from rce_path import __version__
from rce_path.cli import main
from rce_path.findings import ScanReport


def test_release_versions_agree(capsys):
    import pytest

    project = tomllib.loads((Path(__file__).resolve().parents[1] / "pyproject.toml").read_text())
    report = ScanReport(root=".", status="completed", target_syntax="Python 3.11")
    assert project["project"]["version"] == __version__ == report.tool_version
    with pytest.raises(SystemExit) as result:
        main(["--version"])
    assert result.value.code == 0
    assert capsys.readouterr().out.strip() == f"rce-path {__version__}"


def test_source_checkout_version_overrides_stale_installed_metadata(tmp_path, monkeypatch):
    from rce_path import _version

    project_file = tmp_path / "pyproject.toml"
    project_file.write_text('[project]\nname = "rce-path"\nversion = "99.1.dev2"\n')
    monkeypatch.setattr(_version, "__file__", str(tmp_path / "src" / "rce_path" / "_version.py"))
    monkeypatch.setattr(_version, "version", lambda name: "99.0")
    assert _version._get_version() == "99.1.dev2"
    # A second edit must work without reinstalling distribution metadata.
    project_file.write_text('[project]\nname = "rce-path"\nversion = "99.2"\n')
    assert _version._get_version() == "99.2"


def test_installed_package_uses_distribution_metadata(tmp_path, monkeypatch):
    from rce_path import _version

    # A nearby unrelated project must not override an installed package's version.
    (tmp_path / "pyproject.toml").write_text('[project]\nversion = "99.0"\n')
    monkeypatch.setattr(
        _version, "__file__", str(tmp_path / "site-packages" / "rce_path" / "_version.py")
    )

    def installed_version(name):
        assert name == "rce-path"
        return "99.1.dev2"

    monkeypatch.setattr(_version, "version", installed_version)
    assert _version._get_version() == "99.1.dev2"


def test_static_api_does_not_import_ai_sdks():
    import subprocess
    import sys

    source = Path(__file__).resolve().parents[1] / "src"
    script = f"import sys; sys.path.insert(0, {str(source)!r}); import rce_path; assert 'openai' not in sys.modules; assert 'ollama' not in sys.modules"
    result = subprocess.run([sys.executable, "-I", "-c", script], capture_output=True, timeout=10)
    assert result.returncode == 0, result.stderr.decode()
