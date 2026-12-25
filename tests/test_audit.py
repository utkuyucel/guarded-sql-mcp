"""The audit log is the record of what the agent asked and what happened."""

import json

import pytest

from guarded_sql_mcp.audit import AuditLog


def test_each_record_is_one_json_line_with_a_timestamp(tmp_path):
    log = AuditLog(tmp_path / "audit.jsonl")

    log.record(tool="run_query", sql="SELECT 1", outcome="answered", rows=1)

    (line,) = (tmp_path / "audit.jsonl").read_text().splitlines()
    record = json.loads(line)
    assert record.pop("ts").endswith("+00:00")
    assert record == {"tool": "run_query", "sql": "SELECT 1", "outcome": "answered", "rows": 1}


def test_records_are_appended_not_overwritten(tmp_path):
    path = tmp_path / "audit.jsonl"
    AuditLog(path).record(outcome="refused")
    AuditLog(path).record(outcome="answered")

    outcomes = [json.loads(line)["outcome"] for line in path.read_text().splitlines()]

    assert outcomes == ["refused", "answered"]


def test_text_with_line_breaks_stays_on_one_line(tmp_path):
    # One record per line is what makes the file readable with grep and jq.
    path = tmp_path / "audit.jsonl"

    AuditLog(path).record(sql="SELECT 1\n-- second line")

    assert len(path.read_text().splitlines()) == 1


def test_log_that_cannot_be_written_is_an_error_at_once(tmp_path):
    with pytest.raises(OSError, match="No such file or directory"):
        AuditLog(tmp_path / "no" / "such" / "folder" / "audit.jsonl")
