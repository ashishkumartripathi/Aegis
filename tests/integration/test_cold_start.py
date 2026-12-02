"""Cold start: a fresh database must serve health and run a real scan.

The desktop shell launches the engine against whatever database it finds, which
on first run is nothing at all. These tests pin the two things that used to make
that path fragile: schema creation on startup, and a scan against an empty
database returning findings that survive a process restart.
"""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from backend.storage.database import Database


def test_health_reports_ok_on_a_fresh_database(api_client, tmp_path: Path) -> None:
    """The very first request must work: no tables exist until startup creates them."""
    expected_db = tmp_path / "api.db"

    response = api_client.get("/api/health")

    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ok"
    assert body["offline_default"] is True
    assert body["db_path"] == str(expected_db)
    # The probe stays offline unless explicitly asked, so the engine never
    # phones home just because the UI opened.
    assert body["ollama"]["reachable"] == "not_probed"
    assert expected_db.exists(), "startup must create the database file"


def test_scan_runs_on_an_empty_database_and_persists_findings(
    api_client, vulnerable_sample, tmp_path: Path
) -> None:
    """A scan issued seconds after first launch must produce storable findings."""
    response = api_client.post("/api/scans", json={"target_path": str(vulnerable_sample)})

    assert response.status_code == 200, response.text
    report = response.json()
    assert report["status"] == "completed"
    assert report["metrics"]["files_scanned"] >= 4
    assert report["metrics"]["ai_requests_made"] == 0
    assert len(report["findings"]) >= 13

    # Findings must be readable back through the API, not just in the response.
    fetched = api_client.get(f"/api/scans/{report['scan_id']}")
    assert fetched.status_code == 200
    assert len(fetched.json()["findings"]) >= 13

    # ...and they must actually be on disk, or the console would forget every
    # scan the moment the sidecar exits.
    connection = sqlite3.connect(tmp_path / "api.db")
    try:
        rows = connection.execute(
            "SELECT COUNT(*) FROM findings WHERE scan_id = ?", (report["scan_id"],)
        ).fetchone()
    finally:
        connection.close()
    assert rows is not None and rows[0] >= 13


def test_database_reopens_after_restart_with_history_intact(
    api_client, vulnerable_sample, tmp_path: Path
) -> None:
    """Quitting and relaunching must not wipe the previous scan history."""
    created = api_client.post("/api/scans", json={"target_path": str(vulnerable_sample)})
    assert created.status_code == 200
    scan_id = created.json()["scan_id"]

    # A fresh Database over the same file is what the second launch sees.
    reopened = Database(tmp_path / "api.db")
    assert reopened.get_report(scan_id) is not None

    listed = api_client.get("/api/scans")
    assert listed.status_code == 200
    assert any(item["scan_id"] == scan_id for item in listed.json())


@pytest.mark.parametrize("path", ["/app/", "/app/index.html"])
def test_spa_shell_is_mounted(api_client, path: str) -> None:
    """The desktop window loads the same dist the engine serves at /app."""
    response = api_client.get(path)
    if response.status_code == 404:
        pytest.skip("frontend/dist is not built in this environment")
    assert response.status_code == 200
    assert 'id="root"' in response.text
