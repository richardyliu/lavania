from pathlib import Path

from scripts import language_scan


def test_claude_config_is_scanned_but_embedded_worktrees_are_skipped(tmp_path: Path) -> None:
    config = tmp_path / ".claude" / "settings.json"
    embedded = tmp_path / ".claude" / "worktrees" / "old" / "copied.py"
    config.parent.mkdir(parents=True)
    embedded.parent.mkdir(parents=True)
    config.write_text("{}", encoding="utf-8")
    embedded.write_text("copied = True", encoding="utf-8")

    files = language_scan._text_files(tmp_path)

    assert config in files
    assert embedded not in files


def test_desktop_swift_and_packaging_templates_are_scanned_but_swift_build_is_skipped(
    tmp_path: Path,
) -> None:
    swift_view = tmp_path / "desktop" / "LavaniaApp" / "Sources" / "LavaniaApp" / "App.swift"
    plist_template = tmp_path / "packaging" / "macos" / "Info.plist.template"
    entitlements = tmp_path / "packaging" / "macos" / "Lavania.entitlements"
    swift_build = tmp_path / "desktop" / "LavaniaApp" / ".build" / "debug" / "Generated.swift"
    for path in (swift_view, plist_template, entitlements, swift_build):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("Lavania", encoding="utf-8")

    files = language_scan._text_files(tmp_path)

    assert swift_view in files
    assert plist_template in files
    assert entitlements in files
    assert swift_build not in files
