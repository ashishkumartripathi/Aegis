"""Contract tests for the desktop release pipeline.

The workflow, the sidecar builder and `tauri.conf.json` have to agree on three
things that break silently when one of them drifts:

* the set of Rust target triples,
* the sidecar file name Tauri resolves from `externalBin`,
* the `--parent-pid` handshake between the Rust shell and the Python engine.

These assertions are cheap and catch a broken release before a 90-minute matrix
run finds out the hard way.
"""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = REPO_ROOT / ".github" / "workflows" / "release-desktop.yml"
TAURI_CONF = REPO_ROOT / "desktop" / "src-tauri" / "tauri.conf.json"
SHELL_RS = REPO_ROOT / "desktop" / "src-tauri" / "src" / "lib.rs"

EXPECTED = {
    "windows-latest": ("x86_64-pc-windows-msvc", "nsis,msi"),
    "ubuntu-22.04": ("x86_64-unknown-linux-gnu", "appimage,deb"),
    # Pinned, not `macos-latest`: the floating label cancelled a job with zero
    # steps in run #1 (the image never provisioned), and a release must not
    # depend on an alias someone else rolls forward.
    "macos-15": ("aarch64-apple-darwin", "dmg"),
    "macos-15-intel": ("x86_64-apple-darwin", "dmg"),
}


@pytest.fixture(scope="module")
def workflow() -> dict:
    assert WORKFLOW.exists(), "release workflow is missing"
    with WORKFLOW.open(encoding="utf-8") as handle:
        return yaml.safe_load(handle)


@pytest.fixture(scope="module")
def build_sidecar():
    """Load desktop/build_sidecar.py without making `desktop` a package."""
    spec = importlib.util.spec_from_file_location(
        "aegis_build_sidecar", REPO_ROOT / "desktop" / "build_sidecar.py"
    )
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def _triggers(workflow: dict) -> dict:
    # PyYAML resolves the bare `on:` key to the boolean True (YAML 1.1).
    return workflow.get("on") or workflow.get(True) or {}


def test_workflow_has_both_triggers(workflow) -> None:
    triggers = _triggers(workflow)
    assert [tag for tag in triggers["push"]["tags"]] == ["v*"]
    assert "workflow_dispatch" in triggers


def test_matrix_covers_every_platform(workflow) -> None:
    entries = workflow["jobs"]["build"]["strategy"]["matrix"]["include"]
    found = {entry["os"]: (entry["triple"], entry["bundles"]) for entry in entries}
    assert found == EXPECTED


@pytest.mark.parametrize("os_name,triple,bundles", [(k, *v) for k, v in EXPECTED.items()])
def test_each_job_freezes_its_own_sidecar(workflow, os_name, triple, bundles) -> None:
    """PyInstaller cannot cross-compile: the sidecar must be built on the runner."""
    steps = workflow["jobs"]["build"]["steps"]
    sidecar_steps = [s for s in steps if "build_sidecar.py" in str(s.get("run", ""))]
    assert sidecar_steps, "no step builds the engine sidecar"
    assert "--target" in sidecar_steps[0]["run"]


def test_sidecar_names_match_the_tauri_external_bin_contract(build_sidecar) -> None:
    external = yaml.safe_load(TAURI_CONF.read_text(encoding="utf-8"))["bundle"]["externalBin"]
    assert external == ["binaries/aegis-engine"]

    for triple in EXPECTED.values():
        path = build_sidecar.sidecar_path(triple[0])
        expected_suffix = ".exe" if "windows" in triple[0] else ""
        assert path.name == f"aegis-engine-{triple[0]}{expected_suffix}"
        assert path.parent.name == "binaries"


def test_build_step_targets_the_matrix_triple(workflow) -> None:
    """`npm run tauri build` must be told which triple and which bundle formats."""
    steps = workflow["jobs"]["build"]["steps"]
    builds = [s for s in steps if "tauri build" in str(s.get("run", ""))]
    assert len(builds) == 1
    command = builds[0]["run"]
    assert "--target" in command
    assert "--bundles" in command


def test_assets_are_staged_under_canonical_names(workflow) -> None:
    """Tauri names bundles "Aegis_1.0.0_x64-setup.exe"; the site does not."""
    steps = workflow["jobs"]["build"]["steps"]
    staging = [s for s in steps if "Stage canonical asset names" in s.get("name", "")]
    assert staging, "no step stages the release assets"
    script = staging[0]["run"]
    for name in ("win-x64.exe", "win-x64.msi", "x86_64.AppImage", "amd64.deb", "aarch64.dmg", "x64.dmg"):
        assert f"Aegis-${{VERSION}}-{name}" in script, name


def test_site_filenames_match_the_asset_names_ci_uploads(workflow) -> None:
    """A card pointing at a name no job produces is a 404 on the live site.

    The version comes from `tauri.conf.json` rather than a literal: hardcoding it
    here meant a version bump failed the suite instead of failing when the site
    and the bundle actually disagreed.
    """
    data = (REPO_ROOT / "website" / "src" / "data" / "integrations.ts").read_text(encoding="utf-8")
    staging = next(
        s for s in workflow["jobs"]["build"]["steps"] if "Stage canonical asset names" in s.get("name", "")
    )["run"]
    config = json.loads(
        (REPO_ROOT / "desktop" / "src-tauri" / "tauri.conf.json").read_text(encoding="utf-8")
    )
    version = config["version"]
    assert f"/v{version}" in data, f"RELEASE_BASE does not point at v{version}"
    for suffix in ("win-x64.exe", "aarch64.dmg", "x86_64.AppImage"):
        filename = f"Aegis-{version}-{suffix}"
        assert filename in data, f"{filename} missing from the site data"
        assert suffix in staging, f"{filename} is never uploaded"


def test_release_is_drafted_first_and_published_last(workflow) -> None:
    """A failed matrix must not leave a half-populated public release."""
    assert workflow["jobs"]["build"]["needs"] == "prepare"
    prepare = "\n".join(str(s.get("run", "")) for s in workflow["jobs"]["prepare"]["steps"])
    assert "--draft" in prepare

    checksums = workflow["jobs"]["checksums"]
    assert checksums["needs"] == "build"
    commands = "\n".join(str(step.get("run", "")) for step in checksums["steps"])
    assert "sha256sum -c SHA256SUMS" in commands
    assert "gh release upload" in commands
    assert "--draft=false" in commands


def test_shell_passes_its_pid_to_the_engine() -> None:
    source = SHELL_RS.read_text(encoding="utf-8")
    assert "--parent-pid" in source
    assert "std::process::id()" in source


def test_engine_accepts_the_flag_on_the_command_line() -> None:
    """The flag must be a real Click option on `serve`.

    Asserted against the parsed parameter model instead of the rendered help:
    Rich wraps and colourises the option column, so a substring match on
    `--help` output measures the terminal width, not the CLI. That is precisely
    how this test passed locally and failed on CI (run #12 annotation).
    """
    import typer.main
    from typer.testing import CliRunner

    from cli.main import app

    result = CliRunner().invoke(app, ["serve", "--help"])
    assert result.exit_code == 0  # rendering itself must not raise

    serve = typer.main.get_command(app).commands["serve"]
    assert "--parent-pid" in [opt for param in serve.params for opt in param.opts]


def test_entry_point_arms_the_watchdog_before_typer() -> None:
    """A forced kill must be survivable even if argv is never parsed."""
    source = (REPO_ROOT / "desktop" / "engine_entry.py").read_text(encoding="utf-8")
    assert "start_parent_watchdog" in source
    assert source.index("_arm_parent_watchdog()") < source.index("from cli.main import app")
