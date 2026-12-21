
def calculate_risk(findings):
    score = 0

    severity_points = {
        "ERROR": 30,
        "WARNING": 15,
        "INFO": 5
    }

    critical_rules = [
        "eval-detected",
        "subprocess-shell-true",
        "sql-injection",
        "hardcoded-credential"
    ]

    seen_findings = set()

    for finding in findings:
        check_id = finding.get("check_id", "").lower()

        extra = finding.get("extra", {})
        severity = extra.get("severity", "INFO").upper()

        # Get line number from Semgrep's result
        line = finding.get("start", {}).get("line", 0)
        path = finding.get("path", "")

        # Avoid counting the same finding twice
        finding_key = (path, check_id, line)

        if finding_key in seen_findings:
            continue

        seen_findings.add(finding_key)

        points = severity_points.get(severity, 5)

        # Give critical vulnerabilities a minimum score
        if any(rule in check_id for rule in critical_rules):
            points = max(points, 40)

        score += points

    # Keep the score between 0 and 100
    score = min(score, 100)

    if score >= 70:
        level = "HIGH"
    elif score >= 35:
        level = "MEDIUM"
    else:
        level = "LOW"

    return {
        "score": score,
        "level": level
    }
