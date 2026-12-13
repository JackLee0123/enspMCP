"""Shared pytest fixtures to keep persistent MCP state isolated from user home dir."""

from __future__ import annotations

import atexit
import os
import shutil
import tempfile
from pathlib import Path
import pytest

# Isolate state directory BEFORE importing `ensp_mcp.server` so module-level init never touches ~/.ensp_mcp
_BOOT_STATE_DIR = tempfile.mkdtemp(prefix="ensp_mcp_pytest_boot_")
os.environ["ENSP_MCP_STATE_DIR"] = _BOOT_STATE_DIR
atexit.register(lambda: shutil.rmtree(_BOOT_STATE_DIR, ignore_errors=True))

from ensp_mcp import server  # noqa: E402
from ensp_mcp.state_store import StateStore  # noqa: E402


@pytest.fixture(autouse=True)
def isolated_state_store(tmp_path: Path):
    """Redirect server state persistence to a temporary directory for every test."""
    store = StateStore(tmp_path / ".ensp_mcp_test_state")
    server.init_persistent_state(store)
    yield store
    server.registry.active = None
    server.registry.clear_aliases()
    server.history_recorder.clear()
