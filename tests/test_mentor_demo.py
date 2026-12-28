"""Mentor summary requires successful verification and is offline deterministic."""

from pathlib import Path

import httpx

from bear_research import mentor_demo

BASE = Path(__file__).resolve().parents[1] / "examples"


def test_verified_demo_transcript(monkeypatch, capsys):
    def blocked(*args, **kwargs):
        raise AssertionError("unexpected network")

    monkeypatch.setattr(httpx.Client, "request", blocked)
    assert mentor_demo.main(["--examples", str(BASE)]) == 0
    result = capsys.readouterr()
    assert result.err == ""
    expected = (BASE / "mentor-demo-v1" / "expected.txt").read_text(encoding="utf-8")
    assert result.out == expected


def test_failed_verification_suppresses_summary(monkeypatch, capsys, tmp_path):
    def fail(_):
        raise ValueError("evidence mismatch")

    monkeypatch.setattr(mentor_demo, "verify", fail)
    assert mentor_demo.main(["--examples", str(tmp_path)]) == 1
    result = capsys.readouterr()
    assert "evidence mismatch" in result.err
    assert "BEAR independent research" not in result.out


def test_missing_examples(capsys, tmp_path):
    assert mentor_demo.main(["--examples", str(tmp_path)]) == 1
    assert "Mentor demo failed" in capsys.readouterr().err
