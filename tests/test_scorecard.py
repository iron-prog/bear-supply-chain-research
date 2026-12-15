import json

import pytest

from bear_research.scorecard import (
    load_scorecard,
    normalize_check,
    normalize_scorecard,
)


@pytest.mark.parametrize("score", [0, 5, 10])
def test_valid_scores_are_preserved(score):
    result = normalize_check(
        {
            "name": "Code-Review",
            "score": score,
        }
    )

    assert result["score"] == score
    assert result["status"] == "evaluated"


def test_authentication_error_is_not_zero():
    result = normalize_check(
        {
            "name": "Branch-Protection",
            "score": -1,
            "reason": "internal error: token cannot read rules",
        }
    )

    assert result["score"] is None
    assert result["raw_score"] == -1
    assert result["status"] == "collection_error"


def test_unavailable_check():
    result = normalize_check(
        {
            "name": "Signed-Releases",
            "score": -1,
            "reason": "no releases found",
        }
    )

    assert result["score"] is None
    assert result["status"] == "unavailable"


@pytest.mark.parametrize("score", [None, -2, 11, True, "5"])
def test_invalid_scores(score):
    result = normalize_check(
        {
            "name": "Example",
            "score": score,
        }
    )

    assert result["score"] is None
    assert result["status"] == "unknown"


def test_check_coverage():
    payload = {
        "repo": {
            "name": "github.com/example/project",
            "commit": "abc123",
        },
        "score": 7.5,
        "checks": [
            {"name": "License", "score": 10},
            {"name": "Code-Review", "score": 5},
            {"name": "Packaging", "score": -1},
            {"name": "Branch-Protection", "score": -1},
        ],
    }

    result = normalize_scorecard(payload)

    assert result["score"] == 7.5
    assert result["total_checks"] == 4
    assert result["evaluated_checks"] == 2
    assert result["unavailable_checks"] == 2
    assert result["check_coverage"] == 0.5


def test_empty_checks():
    result = normalize_scorecard({"checks": []})

    assert result["check_coverage"] is None


def test_missing_repository(tmp_path):
    result = load_scorecard(
        "github.com/fastapi/fastapi",
        tmp_path / "missing.json",
    )

    assert result["status"] == "missing"
    assert result["score"] is None


def test_invalid_json(tmp_path):
    path = tmp_path / "invalid.json"
    path.write_text("not valid JSON")

    result = load_scorecard("github.com/example/project", path)

    assert result["status"] == "invalid_data"


def test_repository_mismatch(tmp_path):
    path = tmp_path / "scorecard.json"
    path.write_text(
        json.dumps(
            {
                "repo": {"name": "github.com/example/other"},
                "checks": [],
            }
        )
    )

    result = load_scorecard("github.com/example/project", path)

    assert result["status"] == "invalid_data"


def test_valid_cached_result(tmp_path):
    path = tmp_path / "scorecard.json"
    path.write_text(
        json.dumps(
            {
                "repo": {"name": "github.com/example/project"},
                "score": 8.0,
                "checks": [{"name": "License", "score": 10}],
            }
        )
    )

    result = load_scorecard("github.com/example/project", path)

    assert result["status"] == "available"
    assert result["score"] == 8.0
    assert result["check_coverage"] == 1.0
