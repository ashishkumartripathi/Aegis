"""Spec-vs-copy consistency.

The product spec lives in several places for good reasons: the Tauri config owns
the build, the workflow owns the matrix, the site owns the presentation. This
module keeps them from drifting apart — a version bump, a new target, or a stale
screenshot caption fails here instead of shipping.

`integrations.ts` is treated as the single source of truth for the download
matrix; the README table and the rendered page are checked against it.
"""

from __future__ import annotations

import functools
import http.server
import json
import os
import re
import shutil
import socket
import subprocess
import threading
from pathlib import Path

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
TAURI_CONF = REPO_ROOT / "desktop" / "src-tauri" / "tauri.conf.json"
MOBILE_CONF = REPO_ROOT / "desktop" / "src-tauri" / "tauri.mobile.conf.json"
SITE_DATA = REPO_ROOT / "website" / "src" / "data" / "integrations.ts"
README = REPO_ROOT / "README.md"
WORKFLOW = REPO_ROOT / ".github" / "workflows" / "release-desktop.yml"

# Six installers, in the order the README table lists them. Each maps to one
# half of an `integrations.ts` size string ("41.4 / 42.1 MB" -> .exe, .msi).
ARTIFACTS = (
    ("win-x64.exe", "windows", 0),
    ("win-x64.msi", "windows", 1),
    ("aarch64.dmg", "macos", 0),
    ("x64.dmg", "macos", 1),
    ("x86_64.AppImage", "linux", 0),
    ("amd64.deb", "linux", 1),
)

VERSION = json.loads(TAURI_CONF.read_text(encoding="utf-8"))["version"]
DOWNLOAD_HEADLINE = "Six native installers across Windows, macOS and Linux."


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def _installer_blocks() -> dict[str, dict[str, str]]:
    """Pull the id/arch/size/status fields out of the site data."""
    text = _read(SITE_DATA)
    start = text.index("export const installers: Installer[] = [")
    body = text[start : text.index("];", start)]

    blocks: dict[str, dict[str, str]] = {}
    for chunk in body.split("{")[1:]:
        identifier = re.search(r'id: "([a-z]+)"', chunk)
        if not identifier:
            continue
        fields = {}
        for key in ("arch", "size", "status", "cta", "url"):
            match = re.search(rf'{key}: "([^"]+)"', chunk)
            if match:
                fields[key] = match.group(1)
        blocks[identifier.group(1)] = fields
    return blocks


def _size_parts(block: dict[str, str]) -> list[str]:
    """'41.4 / 42.1 MB' -> ['41.4 MB', '42.1 MB']: the unit is only on the last one."""
    return [f"{number} MB" for number in re.findall(r"[\d.]+", block["size"])]


# --------------------------------------------------------------------------- 1
def test_version_is_identical_everywhere() -> None:
    """One version, five files. A half-finished bump is the classic drift."""
    pyproject = _read(REPO_ROOT / "pyproject.toml")
    pyproject_version = re.search(r'(?m)^version = "([^"]+)"', pyproject)
    assert pyproject_version, "pyproject.toml has no version"

    versions = {
        "pyproject.toml": pyproject_version.group(1),
        "tauri.conf.json": json.loads(_read(TAURI_CONF))["version"],
        "tauri.mobile.conf.json": json.loads(_read(MOBILE_CONF))["version"],
    }

    site = _read(SITE_DATA)
    base = re.search(r"""RELEASE_BASE\s*=\s*["`][^"`]*?/download/v([\d.]+)""", site)
    assert base, "RELEASE_BASE does not carry a version"
    versions["integrations.ts (RELEASE_BASE)"] = base.group(1)

    site_version = re.search(r'version: "v([\d.]+)"', site)
    assert site_version, "integrations.ts has no release version"
    versions["integrations.ts (release.version)"] = site_version.group(1)

    readme_tags = set(re.findall(r"releases/tag/v([\d.]+)", _read(README)))
    assert len(readme_tags) == 1, f"README links more than one release: {readme_tags}"
    versions["README.md"] = readme_tags.pop()

    assert versions == {name: VERSION for name in versions}, versions


def test_readme_and_site_use_the_shipping_filenames() -> None:
    """Every advertised filename must be one the workflow actually stages."""
    readme = _read(README)
    site = _read(SITE_DATA)
    for suffix, _, _ in ARTIFACTS:
        filename = f"Aegis-{VERSION}-{suffix}"
        assert filename in readme, f"README never mentions {filename}"
    for suffix in ("win-x64.exe", "aarch64.dmg", "x86_64.AppImage"):
        assert f"Aegis-{VERSION}-{suffix}" in site, f"site has no link for {suffix}"


def test_checksum_map_matches_the_published_manifest() -> None:
    """Every digest shown on a card must equal the shipped SHA256SUMS line."""
    manifest = _read(REPO_ROOT / "website" / "public" / "downloads" / "SHA256SUMS")
    published = {}
    for line in manifest.splitlines():
        line = line.strip()
        if not line:
            continue
        digest, _, name = line.partition("  ")
        published[name.strip()] = digest.strip()

    expected = {f"Aegis-{VERSION}-{suffix}" for suffix, _, _ in ARTIFACTS}

    site = _read(SITE_DATA)
    start = site.index("export const checksums: Record<string, string> = {")
    block = site[start : site.index("};", start)]
    shown = dict(re.findall(r'"([^"]+)":\s*"([0-9a-f]{64})"', block))

    if not published:
        # A bump empties both files because digests cannot exist before the
        # assets do. Half-synced is not allowed: a card showing a digest with no
        # published manifest is exactly the lie this test exists to catch.
        assert shown == {}, f"cards claim digests but no manifest is published: {sorted(shown)}"
        pytest.skip(f"v{VERSION} digests not synced yet; run the post-release sync")

    assert set(published) == expected, f"manifest covers {sorted(published)}"
    assert set(shown) == expected, f"card digests cover {sorted(shown)}"
    for name, digest in shown.items():
        assert digest == published[name], f"{name} digest does not match the release"


# --------------------------------------------------------------------------- 2
def test_release_matrix_matches_the_copy() -> None:
    """The workflow's targets, the site's filenames and the README must agree."""
    workflow = yaml.safe_load(_read(WORKFLOW))
    matrix = workflow["jobs"]["build"]["strategy"]["matrix"]["include"]
    triples = {entry["triple"] for entry in matrix}

    assert triples == {
        "x86_64-pc-windows-msvc",
        "x86_64-unknown-linux-gnu",
        "aarch64-apple-darwin",
        "x86_64-apple-darwin",
    }, triples

    staging = next(
        step["run"]
        for step in workflow["jobs"]["build"]["steps"]
        if "canonical" in step.get("name", "").lower()
    )
    for suffix, _, _ in ARTIFACTS:
        assert f"Aegis-${{VERSION}}-{suffix}" in staging, f"{suffix} is never staged"
        assert suffix in staging

    # The README table must list each artifact with its own size.
    readme = _read(README)
    blocks = _installer_blocks()
    for suffix, os_id, index in ARTIFACTS:
        size = _size_parts(blocks[os_id])[index]
        row = next(
            (line for line in readme.splitlines() if f"Aegis-{VERSION}-{suffix}" in line),
            None,
        )
        assert row is not None, f"README has no row for {suffix}"
        assert size in row, f"README row for {suffix} does not say {size}"


def test_file_sizes_are_realistic() -> None:
    """Guards against a placeholder like '52 MB' on a 36 MB dmg."""
    blocks = _installer_blocks()
    for os_id in ("windows", "macos", "linux"):
        for part in _size_parts(blocks[os_id]):
            match = re.fullmatch(r"([\d.]+) MB", part)
            assert match, f"{os_id} size is not 'NN.N MB': {part!r}"
            megabytes = float(match.group(1))
            assert 20 <= megabytes <= 200, f"{os_id} size {megabytes} MB is implausible"

    # Windows ships x64 only; ARM64 was advertised but never built.
    assert "x64" in blocks["windows"]["arch"]
    assert "ARM64" not in blocks["windows"]["arch"]


def test_mobile_platforms_are_labelled_as_unpublished() -> None:
    """No store links or invented sizes for builds that do not exist yet."""
    site_src = (REPO_ROOT / "website" / "src")
    for path in site_src.rglob("*.ts*"):
        text = _read(path)
        for forbidden in ("apps.apple.com", "play.google.com", "Open App Store", "Open Google Play"):
            assert forbidden not in text, f"{forbidden} in {path.relative_to(REPO_ROOT)}"

    blocks = _installer_blocks()
    for os_id in ("ios", "android"):
        block = blocks[os_id]
        assert block["status"] == "preview"
        assert block["size"].lower().startswith("coming soon")
        assert block["url"].startswith("https://github.com/ashishkumartripathi/Aegis")
        assert not re.search(r"\d+\s*MB", block["size"])


# --------------------------------------------------------------------------- 3
def test_no_stale_branding_or_dates() -> None:
    """The old name and the old release month must be gone from every surface."""
    surfaces = [README, *sorted((REPO_ROOT / "website" / "src").rglob("*.ts*")),
                *sorted((REPO_ROOT / "frontend" / "src").rglob("*.ts*"))]
    stale = ("CodeGuard", "NOVEMBER 2026", "November 2026", "Aegis AI")
    for path in surfaces:
        text = _read(path)
        for needle in stale:
            assert needle not in text, f"{needle!r} still present in {path.relative_to(REPO_ROOT)}"


def test_navbar_wordmark_is_just_aegis() -> None:
    """Hero, README, site nav and console header all say 'Aegis'."""
    nav = _read(REPO_ROOT / "website" / "src" / "components" / "sections" / "TelemetryNav.tsx")
    assert "Aegis" in nav
    assert not re.search(r"Aegis\s*<span[^>]*>\s*AI", nav), "site nav still renders 'Aegis AI'"

    console = _read(REPO_ROOT / "frontend" / "src" / "App.tsx")
    assert not re.search(r"Aegis<span[^>]*>\s*AI", console), "console header still renders 'Aegis AI'"

    readme = _read(README)
    # The banner replaced the old text H1, so the heading has to wrap it.
    assert re.search(r"<h1[^>]*>.*?Aegis", readme, re.S), "README has no H1 naming Aegis"


# --------------------------------------------------------------------------- 4
def npm_argv(*args: str) -> list[str]:
    """argv for an npm command, without a shell on either platform.

    Two traps live here. `shell=True` with a *list* passes only `args[0]` to
    `sh -c` on POSIX, so `["npm", "run", "build"]` ran bare `npm` and exited 1 —
    a failure that never reproduces on Windows, where the list is joined into one
    command line. And `shell=True` with a string is command injection by
    construction; this project's own scanner flags it as critical.

    So: no shell. On Windows npm is `npm.cmd`, which only `cmd.exe` can execute,
    hence the explicit wrapper; elsewhere npm is a real executable.
    """
    if os.name == "nt":
        return ["cmd", "/c", "npm", *args]
    return [shutil.which("npm") or "npm", *args]


def run_npm(*args: str, cwd: Path, timeout: int = 300) -> subprocess.CompletedProcess[str]:
    """Run npm, failing the test with the tail of its output rather than a bare code."""
    argv = npm_argv(*args)
    result = subprocess.run(argv, cwd=cwd, capture_output=True, text=True, timeout=timeout)
    if result.returncode != 0:
        tail = "\n".join((result.stdout + result.stderr).strip().splitlines()[-20:])
        pytest.fail(f"`{' '.join(argv)}` exited {result.returncode} in {cwd}:\n{tail}")
    return result


def _browser_tools_missing(reason: str) -> None:
    """Skip locally, fail in CI.

    A skip is honest on a laptop without Node. In CI it means the rendered-copy
    guard quietly stopped guarding while the build stayed green — the failure
    mode this test exists to prevent, so it must be loud there.
    """
    if os.environ.get("CI"):
        pytest.fail(f"rendered-copy check cannot run in CI: {reason}")
    pytest.skip(reason)


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


@pytest.mark.slow
def test_rendered_site_matches_the_spec() -> None:
    """Build the site, open it in Chromium, and compare what a visitor sees."""
    node = shutil.which("node")
    website = REPO_ROOT / "website"
    if node is None:
        _browser_tools_missing("node is not on PATH")
    if not (website / "node_modules" / "playwright").exists():
        _browser_tools_missing("website/node_modules/playwright is missing (run `npm ci` in website/)")

    # Rebuild unless explicitly skipped: a stale dist is precisely the drift this
    # test exists to catch, and it once hid a missing favicon link.
    if os.environ.get("AEGIS_SKIP_SITE_BUILD") != "1":
        run_npm("run", "build", cwd=website)

    handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=str(website / "dist"))
    server = http.server.ThreadingHTTPServer(("127.0.0.1", _free_port()), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        url = f"http://127.0.0.1:{server.server_address[1]}/"
        completed = subprocess.run(
            [node, str(website / "scripts" / "verify-copy.mjs"), url],
            cwd=website,
            capture_output=True,
            text=True,
            timeout=240,
            shell=False,
        )
    finally:
        server.shutdown()
        server.server_close()

    assert completed.returncode == 0, completed.stderr[-2000:]
    report = json.loads(completed.stdout)

    # Leave proof on the run page: a green tick alone cannot show that the
    # browser step actually executed and what it saw.
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_path:
        with open(summary_path, "a", encoding="utf-8") as handle:
            handle.write(
                f"- rendered copy: {len(report.get('cards', []))} cards, "
                f"{len(report.get('consoleErrors', []))} console errors, "
                f"wordmark `{(report.get('navLines') or ['?'])[0]}`\n"
            )

    assert report["consoleErrors"] == [], report["consoleErrors"]
    assert report["emptyAnchors"] == 0

    # Branding and release identity
    assert report["navLines"][0] == "Aegis"
    assert any(pill.startswith(f"V{VERSION}") for pill in report["pills"]), report["pills"]
    assert any("DECEMBER 2026" in pill for pill in report["pills"]), report["pills"]
    assert report["headline"] == DOWNLOAD_HEADLINE

    # Every card must match the data file it was generated from.
    blocks = _installer_blocks()
    cards = {card["os"]: card for card in report["cards"]}
    assert set(cards) == {"Windows", "macOS", "Linux", "iOS", "Android"}

    for os_name, os_id in (("Windows", "windows"), ("macOS", "macos"), ("Linux", "linux")):
        card = cards[os_name]
        assert card["arch"] == blocks[os_id]["arch"], card
        assert card["size"] == blocks[os_id]["size"], card
        assert card["href"].startswith(f"https://github.com/ashishkumartripathi/Aegis/releases/download/v{VERSION}/")
        assert card["hasDownloadAttr"] is True
        assert card["hasChecksumToggle"] is True

    for os_name in ("iOS", "Android"):
        card = cards[os_name]
        assert card["size"] == "COMING SOON", card
        assert card["hasDownloadAttr"] is False
        assert card["hasChecksumToggle"] is False
        assert "releases/download" not in (card["href"] or "")
        assert "/tree/main/" in (card["href"] or ""), card
