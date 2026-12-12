from pathlib import Path

from scripts import language_scan, pii_scan, secret_scan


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


def test_repo_scanners_skip_build_and_dist_dirs_but_keep_build_scripts(tmp_path: Path) -> None:
    build_script = tmp_path / "packaging" / "macos" / "build_app.sh"
    dist_manifest = tmp_path / "dist" / "RELEASES.json"
    dist_sums = tmp_path / "dist" / "SHA256SUMS.txt"
    build_out = tmp_path / "build" / "artifact.json"
    swift_build = tmp_path / "desktop" / "LavaniaApp" / ".build" / "debug" / "Generated.swift"
    for path in (build_script, dist_manifest, dist_sums, build_out, swift_build):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("Lavania", encoding="utf-8")

    pii_files = {Path(p) for p in pii_scan._scan_files(str(tmp_path))}
    secret_files = set(secret_scan._text_files(tmp_path))
    language_files = set(language_scan._text_files(tmp_path))

    for scanned in (pii_files, secret_files, language_files):
        assert build_script in scanned
        assert dist_manifest not in scanned
        assert dist_sums not in scanned
        assert build_out not in scanned
        assert swift_build not in scanned
