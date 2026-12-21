
import json
import subprocess
import tempfile
import os


def analyze_code(code):
    """Scan submitted Python code using Semgrep."""

    temp_file_path = None

    try:
        # Create a temporary Python file
        with tempfile.NamedTemporaryFile(
            mode="w",
            suffix=".py",
            encoding="utf-8",
            delete=False
        ) as temp_file:
            temp_file.write(code)
            temp_file_path = temp_file.name

        # Run Semgrep
        result = subprocess.run(
            [
                "semgrep",
                "scan",
                "--config", "auto",
                "--config", "rules/custom-python.yml",
                "--json",
                "--quiet",
                temp_file_path
            ],
            capture_output=True,
            text=True,
            timeout=120
        )

        if result.returncode not in (0, 1):
            raise RuntimeError(
                result.stderr.strip() or "Semgrep scan failed."
            )

        scan_results = json.loads(result.stdout)
        findings = scan_results.get("results", [])

        # Remove duplicate findings
        unique_findings = []
        seen_findings = set()

        for finding in findings:
            check_id = finding.get("check_id", "")
            location = finding.get("start", {})

            # Normalize rule ID
            rule_name = check_id.split(".")[-1]

            if rule_name == "subprocess-shell-true":
                normalized_rule = "subprocess-shell-true"
            else:
                normalized_rule = rule_name

            key = (
                finding.get("path"),
                location.get("line"),
                normalized_rule
            )

            if key not in seen_findings:
                seen_findings.add(key)
                unique_findings.append(finding)

        return unique_findings

    except subprocess.TimeoutExpired:
        raise RuntimeError("Code analysis timed out.")

    except json.JSONDecodeError:
        raise RuntimeError(
            "Could not read Semgrep's analysis results."
        )

    finally:
        # Remove temporary file
        if temp_file_path and os.path.exists(temp_file_path):
            os.remove(temp_file_path)
