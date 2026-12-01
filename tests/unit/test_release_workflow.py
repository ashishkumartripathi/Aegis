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
    "macos-latest": ("aarch64-apple-darwin", "dmg"),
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
        "codeguard_build_sidecar", REPO_ROOT / "desktop" / "build_sidecar.py"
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
    assert external == ["binaries/codeguard-engine"]

    for triple in EXPECTED.values():
        path = build_sidecar.sidecar_path(triple[0])
        expected_suffix = ".exe" if "windows" in triple[0] else ""
        assert path.name == f"codeguard-engine-{triple[0]}{expected_suffix}"
        assert path.parent.name == "binaries"


def test_tauri_action_receives_target_and_bundles(workflow) -> None:
    action_steps = [s for s in workflow["jobs"]["build"]["steps"] if "tauri-action" in str(s.get("uses"))]
    assert action_steps, "tauri-action is not used"
    with_ = action_steps[0]["with"]
    assert with_["projectPath"] == "desktop"
    assert "--target" in with_["args"]
    assert "--bundles" in with_["args"]
    assert with_["tagName"] == "${{ env.RELEASE_TAG }}"


def test_checksums_job_publishes_a_manifest(workflow) -> None:
    job = workflow["jobs"]["checksums"]
    assert job["needs"] == "build"
    commands = "\n".join(str(step.get("run", "")) for step in job["steps"])
    assert "sha256sum" in commands
    assert "SHA256SUMS" in commands
    assert "gh release upload" in commands


def test_shell_passes_its_pid_to_the_engine() -> None:
    source = SHELL_RS.read_text(encoding="utf-8")
    assert "--parent-pid" in source
    assert "std::process::id()" in source


def test_engine_accepts_the_flag_on_the_command_line() -> None:
    from typer.testing import CliRunner

    from cli.main import app

    result = CliRunner().invoke(app, ["serve", "--help"])
    assert result.exit_code == 0
    assert "--parent-pid" in result.output


def test_entry_point_arms_the_watchdog_before_typer() -> None:
    """A forced kill must be survivable even if argv is never parsed."""
    source = (REPO_ROOT / "desktop" / "engine_entry.py").read_text(encoding="utf-8")
    assert "start_parent_watchdog" in source
    assert source.index("_arm_parent_watchdog()") < source.index("from cli.main import app")
