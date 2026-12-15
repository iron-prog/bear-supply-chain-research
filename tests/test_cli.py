import json

import pytest

from bear_research.cli import main


def test_cli_generates_report(tmp_path, capsys):
    sample = tmp_path / "sample.json"
    output = tmp_path / "reports" / "analysis.json"

    sample.write_text(
        json.dumps(
            {
                "repositories": ["github.com/example/project"],
            }
        )
    )

    code = main(
        [
            "--sample",
            str(sample),
            "--data-dir",
            str(tmp_path),
            "--output",
            str(output),
        ]
    )

    assert code == 0
    assert output.exists()

    report = json.loads(output.read_text())

    assert report["summary"]["sample_size"] == 1
    assert report["summary"]["available_sboms"] == 0
    assert "Research summary" in capsys.readouterr().out


def test_missing_manifest(tmp_path, capsys):
    code = main(
        [
            "--sample",
            str(tmp_path / "missing.json"),
        ]
    )

    assert code == 1
    assert "Analysis failed" in capsys.readouterr().err


def test_negative_top():
    with pytest.raises(SystemExit) as exc:
        main(["--top", "-1"])

    assert exc.value.code == 2


def test_help(capsys):
    with pytest.raises(SystemExit) as exc:
        main(["--help"])

    assert exc.value.code == 0
    assert "--data-dir" in capsys.readouterr().out


def test_deterministic_output(tmp_path):
    sample = tmp_path / "sample.json"
    first = tmp_path / "first.json"
    second = tmp_path / "second.json"

    sample.write_text(
        json.dumps(
            {
                "repositories": ["github.com/example/project"],
            }
        )
    )

    for output in (first, second):
        assert (
            main(
                [
                    "--sample",
                    str(sample),
                    "--data-dir",
                    str(tmp_path),
                    "--output",
                    str(output),
                ]
            )
            == 0
        )

    assert first.read_bytes() == second.read_bytes()


def test_cli_shared_packages(tmp_path, capsys):
    sample = tmp_path / "sample.json"

    sample.write_text(
        json.dumps(
            {
                "repositories": [
                    "github.com/example/first",
                    "github.com/example/second",
                ],
            }
        )
    )

    payload = {
        "bomFormat": "CycloneDX",
        "components": [
            {
                "type": "library",
                "purl": "pkg:pypi/example@1.0.0",
            },
        ],
    }

    for name in ("first", "second"):
        path = tmp_path / f"{name}-sbom.json"
        path.write_text(json.dumps(payload))

    assert (
        main(
            [
                "--sample",
                str(sample),
                "--data-dir",
                str(tmp_path),
                "--output",
                str(tmp_path / "report.json"),
                "--top",
                "1",
            ]
        )
        == 0
    )

    assert "2 repositories: pkg:pypi/example@1.0.0" in capsys.readouterr().out
