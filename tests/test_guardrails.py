
import pytest

from ai_review.guardrails import validate_ai_review


def test_valid_finding():
    ai_response = """
    {
        "summary": "One security issue found.",
        "findings": [
            {
                "check_id": "python.eval",
                "line": 5,
                "explanation": "Use of eval detected.",
                "impact": "Untrusted input may execute arbitrary code.",
                "fix": "Use a safer alternative."
            }
        ]
    }
    """

    semgrep_findings = [
        {
            "check_id": "python.eval",
            "start": {"line": 5}
        }
    ]

    result = validate_ai_review(ai_response, semgrep_findings)

    assert len(result["findings"]) == 1


def test_rejects_fake_finding():
    ai_response = """
    {
        "summary": "Issue found.",
        "findings": [
            {
                "check_id": "fake.issue",
                "line": 99,
                "explanation": "Fake issue.",
                "impact": "Fake impact.",
                "fix": "Fake fix."
            }
        ]
    }
    """

    semgrep_findings = [
        {
            "check_id": "python.eval",
            "start": {"line": 5}
        }
    ]

    result = validate_ai_review(ai_response, semgrep_findings)

    assert len(result["findings"]) == 0


def test_rejects_invalid_json():
    with pytest.raises(ValueError):
        validate_ai_review("not json", [])


def test_rejects_duplicate_findings():
    ai_response = """
    {
        "summary": "One issue found.",
        "findings": [
            {
                "check_id": "python.eval",
                "line": 5,
                "explanation": "Use of eval detected.",
                "impact": "Arbitrary code execution.",
                "fix": "Use a safer alternative."
            },
            {
                "check_id": "python.eval",
                "line": 5,
                "explanation": "Duplicate finding.",
                "impact": "Same issue.",
                "fix": "Same fix."
            }
        ]
    }
    """

    semgrep_findings = [
        {
            "check_id": "python.eval",
            "start": {"line": 5}
        }
    ]

    result = validate_ai_review(ai_response, semgrep_findings)

    assert len(result["findings"]) == 1


def test_rejects_incomplete_finding():
    ai_response = """
    {
        "summary": "One issue found.",
        "findings": [
            {
                "check_id": "python.eval",
                "line": 5,
                "explanation": "Use of eval detected.",
                "impact": "",
                "fix": "Use a safer alternative."
            }
        ]
    }
    """

    semgrep_findings = [
        {
            "check_id": "python.eval",
            "start": {"line": 5}
        }
    ]

    result = validate_ai_review(ai_response, semgrep_findings)

    assert len(result["findings"]) == 0
