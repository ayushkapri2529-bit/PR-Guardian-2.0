
import json


def validate_ai_review(ai_response, semgrep_findings):
    try:
        review = json.loads(ai_response)
    except json.JSONDecodeError:
        raise ValueError("AI response is not valid JSON.")

    if not isinstance(review, dict):
        raise ValueError("AI response must be a JSON object.")

    if (
        not isinstance(review.get("summary"), str)
        or not review["summary"].strip()
    ):
        raise ValueError("AI response must contain a valid summary.")

    if not isinstance(review.get("findings"), list):
        raise ValueError("AI response must contain a findings list.")

    # Build references from actual Semgrep findings.
    valid_references = set()

    for finding in semgrep_findings:
        check_id = finding.get("check_id")
        line = finding.get("start", {}).get("line")

        if (
            isinstance(check_id, str)
            and isinstance(line, int)
            and not isinstance(line, bool)
        ):
            valid_references.add((check_id, line))

    validated_findings = []
    seen_references = set()

    for finding in review["findings"]:
        if not isinstance(finding, dict):
            continue

        check_id = finding.get("check_id")
        line = finding.get("line")

        if not isinstance(check_id, str) or not check_id.strip():
            continue

        if (
            not isinstance(line, int)
            or isinstance(line, bool)
        ):
            continue

        reference = (check_id, line)

        # Reject findings not supported by Semgrep.
        if reference not in valid_references:
            continue

        # Reject duplicate findings.
        if reference in seen_references:
            continue

        required_fields = [
            "explanation",
            "impact",
            "fix"
        ]

        if not all(
            isinstance(finding.get(field), str)
            and finding[field].strip()
            for field in required_fields
        ):
            continue

        validated_findings.append(finding)
        seen_references.add(reference)

    return {
        "summary": review["summary"],
        "findings": validated_findings
    }
