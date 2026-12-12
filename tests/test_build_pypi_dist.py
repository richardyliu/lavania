from pathlib import Path
from types import SimpleNamespace

import pytest

from lavania import cli
from scripts import build_pypi_dist


def test_rewrite_distribution_name_keeps_runtime_package_and_changes_public_name(
    tmp_path: Path,
) -> None:
    pyproject = tmp_path / "pyproject.toml"
    pyproject.write_text(
        """[project]
name = "lavania-core"
version = "0.3.1"

[tool.lavania.release]
pypi-distribution = "lavania"
""",
        encoding="utf-8",
    )

    assert build_pypi_dist._rewrite_distribution_name(pyproject) == (
        "lavania",
        "0.3.1",
    )
    rewritten = pyproject.read_text(encoding="utf-8")
    assert 'name = "lavania"' in rewritten
    assert 'pypi-distribution = "lavania"' in rewritten


def test_rewrite_distribution_name_rejects_unexpected_root_name(tmp_path: Path) -> None:
    pyproject = tmp_path / "pyproject.toml"
    pyproject.write_text(
        """[project]
name = "lavania"
version = "0.3.1"

[tool.lavania.release]
pypi-distribution = "lavania"
""",
        encoding="utf-8",
    )

    with pytest.raises(RuntimeError, match="unexpected root distribution"):
        build_pypi_dist._rewrite_distribution_name(pyproject)


def test_install_source_prefers_public_distribution(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[str] = []

    def distribution(name: str) -> SimpleNamespace:
        seen.append(name)
        return SimpleNamespace(
            read_text=lambda filename: (
                '{"url":"file:///tmp/lavania"}' if filename == "direct_url.json" else None
            )
        )

    monkeypatch.setattr("importlib.metadata.distribution", distribution)
    assert cli._install_source() == "/tmp/lavania"
    assert seen == ["lavania"]


def test_install_source_falls_back_to_compatibility_distribution(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen: list[str] = []

    def distribution(name: str) -> SimpleNamespace:
        seen.append(name)
        if name == "lavania":
            raise LookupError(name)
        return SimpleNamespace(
            read_text=lambda filename: (
                '{"url":"file:///tmp/lavania-core"}' if filename == "direct_url.json" else None
            )
        )

    monkeypatch.setattr("importlib.metadata.distribution", distribution)
    assert cli._install_source() == "/tmp/lavania-core"
    assert seen == ["lavania", "lavania-core"]
