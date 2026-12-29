"""Ctrl-C during ingestion: no hang, no lost evidence, and an honest run status."""

from __future__ import annotations

import asyncio
import json
import signal
import sqlite3
from pathlib import Path
from typing import Any

import pytest

from reconx.cli import main as cli
from reconx.config.settings import Settings
from reconx.core.orchestrator import Orchestrator
from reconx.core.scheduler import ScheduledTask, Scheduler
from reconx.core.storage import Storage

SCAN = """<nmaprun><host><address addr="10.0.0.5" addrtype="ipv4"/><ports><port protocol="tcp" portid="80">
<state state="open"/><service name="http" product="nginx" version="1.24.0" method="probed" conf="10"/>
</port></ports></host></nmaprun>"""


def ingest(tmp_path: Path, path: Path) -> None:
    settings = Settings()
    settings.storage.db_path = str(tmp_path / "t.db")
    settings.ui.enabled = False
    orchestrator = Orchestrator(settings=settings)
    try:
        orchestrator.ingest_sync([path], output_path=tmp_path / "graph.json", enable_console=False)
    finally:
        orchestrator.close()


def test_ctrl_c_during_ingestion_exits_with_130(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def interrupt(*_args: Any) -> None:
        raise KeyboardInterrupt

    monkeypatch.setattr(cli, "run_ingest_command", interrupt)
    assert cli.main(["ingest", str(tmp_path)]) == 130
    assert "Cancelled" in capsys.readouterr().err


def test_cancelling_the_scheduler_stops_running_tasks() -> None:
    """A worker used to swallow the cancellation and wait for work forever."""

    events: list[str] = []

    async def work() -> None:
        events.append("started")
        try:
            await asyncio.sleep(30)
        finally:
            events.append("stopped")

    async def interrupt() -> None:
        before = asyncio.all_tasks()
        tasks = [ScheduledTask(name=str(n), module="m", run=work) for n in range(6)]
        run = asyncio.create_task(Scheduler(worker_count=3, rate_limit_per_sec=0).run(tasks))
        while len(events) < 3:
            await asyncio.sleep(0)
        run.cancel()
        done, _ = await asyncio.wait([run], timeout=5)
        assert done and run.cancelled()
        assert events == ["started"] * 3 + ["stopped"] * 3
        assert asyncio.all_tasks() == before

    loop = asyncio.new_event_loop()
    try:
        loop.run_until_complete(asyncio.wait_for(interrupt(), 10))
    finally:
        loop.close()


def test_interrupted_ingestion_keeps_all_evidence(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    scan, probe = tmp_path / "n.xml", tmp_path / "h.jsonl"
    scan.write_text(SCAN)
    probe.write_text("\n".join(json.dumps({"url": f"http://10.0.0.5/{n}", "status_code": 200}) for n in "abc"))
    ingest(tmp_path, scan)

    async def interrupt(_self: Orchestrator) -> None:
        signal.raise_signal(signal.SIGINT)  # as Ctrl-C does; asyncio turns it into a cancellation
        await asyncio.sleep(30)

    monkeypatch.setattr(Orchestrator, "_finalize_correlation", interrupt)
    # Shells start background jobs with SIGINT ignored.
    previous = signal.signal(signal.SIGINT, signal.default_int_handler)
    try:
        with pytest.raises(KeyboardInterrupt):
            ingest(tmp_path, probe)
    finally:
        signal.signal(signal.SIGINT, previous)
    storage = Storage(str(tmp_path / "t.db"))
    [service] = storage.load_assets(asset_type="service")
    storage.close()
    with sqlite3.connect(tmp_path / "t.db") as raw:
        runs = raw.execute("SELECT status, ended_at IS NOT NULL FROM runs ORDER BY started_at").fetchall()
    assert runs == [("completed", 1), ("interrupted", 1)]
    assert sorted(e.source for e in service.evidence.items) == ["http", "http", "http", "nmap"]
