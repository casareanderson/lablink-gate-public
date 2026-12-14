"""Audit stdout: every event is one line on stdout, with no secrets."""
from gate.audit import Audit


def test_each_event_is_one_stdout_line(tmp_path, capsys):
    audit = Audit(tmp_path / "audit.jsonl")
    audit.event("request", "LabLink access requested: LabLink, terminal + wake")
    audit.event("delivered", request_id="r1", device_id="d1")
    audit.event("issued", "LabLink certificate issued: terminal, 8 h", hours=8)
    lines = capsys.readouterr().out.splitlines()
    assert lines == [
        "LabLink access requested: LabLink, terminal + wake",
        "delivered",
        "LabLink certificate issued: terminal, 8 h",
    ]


def test_stdout_never_leaks_secrets(tmp_path, capsys):
    audit = Audit(tmp_path / "audit.jsonl")
    audit.event("request", "LabLink access requested", secret="sup3r-secret-token")
    out = capsys.readouterr().out
    assert "sup3r-secret-token" not in out
    assert "sup3r-secret-token" in (tmp_path / "audit.jsonl").read_text()
