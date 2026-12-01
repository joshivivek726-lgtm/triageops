"""Real-browser tests of the dashboard, using Playwright and headless Chromium.
They start their own Streamlit server and use a temporary database, never data/triageops.db."""
import os
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

import pytest
from playwright.sync_api import Page, expect

from test_dashboard import db  # noqa: F401  (reuses the temporary-database fixture)

ROOT = Path(__file__).resolve().parent.parent
REAL_DB = ROOT / "data" / "triageops.db"
PORT = 8599
URL = f"http://127.0.0.1:{PORT}"


@pytest.fixture(scope="module")
def server(tmp_path_factory):
    before = REAL_DB.stat().st_mtime_ns if REAL_DB.exists() else None
    workdir = tmp_path_factory.mktemp("browser_cwd")
    env = dict(os.environ, PYTHONPATH=str(ROOT))
    proc = subprocess.Popen(
        [sys.executable, "-m", "streamlit", "run", str(ROOT / "triageops" / "dashboard.py"),
         "--server.port", str(PORT), "--server.address", "127.0.0.1",
         "--server.headless", "true", "--browser.gatherUsageStats", "false"],
        cwd=workdir, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    try:
        for _ in range(60):
            try:
                with urllib.request.urlopen(f"{URL}/_stcore/health", timeout=1) as r:
                    if r.read().strip() == b"ok":
                        break
            except OSError:
                time.sleep(0.5)
        else:
            pytest.fail("Streamlit server did not start within 30 seconds")
        yield URL
    finally:
        proc.terminate()
        proc.wait(timeout=10)
    after = REAL_DB.stat().st_mtime_ns if REAL_DB.exists() else None
    assert before == after, "the real database was modified by the browser tests"


def set_database(page: Page, path) -> None:
    box = page.get_by_label("Database")
    box.fill(str(path))
    box.press("Enter")


def metric(page: Page, label: str):
    return page.get_by_test_id("stMetric").filter(has_text=label)


def test_page_loads_and_shows_numbers(page: Page, server, db):
    page.goto(server)
    expect(page.get_by_role("heading", name="TriageOps: analyst review")).to_be_visible()
    set_database(page, db)
    expect(page.get_by_text("Incidents, highest score first")).to_be_visible()
    expect(metric(page, "Incidents")).to_contain_text("2")
    expect(metric(page, "Alerts")).to_contain_text("399")
    expect(metric(page, "High band")).to_contain_text("1")
    expect(metric(page, "Unreviewed")).to_contain_text("2")


def test_missing_database_shows_error_and_creates_nothing(page: Page, server, tmp_path):
    missing = tmp_path / "nope.db"
    page.goto(server)
    set_database(page, missing)
    expect(page.get_by_text("nope.db")).to_be_visible()
    assert not missing.exists()
