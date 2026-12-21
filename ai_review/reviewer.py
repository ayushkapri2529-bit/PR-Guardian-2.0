
import os
import json
from openai import OpenAI
from dotenv import load_dotenv

from ai_review.guardrails import validate_ai_review
from rag.retriever import SecurityRetriever

load_dotenv()


def get_code_snippets(code_by_file, findings, context_lines=5):
    snippets = []

    for finding in findings:
        filename = finding.get("path", "")
        line_number = finding.get("start", {}).get("line")

        if not isinstance(line_number, int):
            continue

        if isinstance(code_by_file, str):
            code = code_by_file
        else:
            code = code_by_file.get(filename, "")

        if not code:
            continue

        lines = code.splitlines()

        start = max(0, line_number - context_lines - 1)
        end = min(len(lines), line_number + context_lines)

        snippet = "\n".join(
            f"{i + 1}: {lines[i]}"
            for i in range(start, end)
        )

        snippets.append(
            f"File: {filename}\n"
            f"Issue at line {line_number}:\n{snippet}"
        )

    return "\n\n".join(snippets)


def review_findings(code_by_file, findings):
    api_key = os.getenv("GROQ_API_KEY")

    if not api_key:
        raise ValueError("Groq API key not found in .env")

    if not findings:
        return {
            "summary": "No issues found.",
            "findings": []
        }

    code_context = get_code_snippets(
        code_by_file,
        findings
    )

    retriever = SecurityRetriever()

    query = " ".join(
        finding.get("check_id", "") + " " +
        finding.get("extra", {}).get("message", "")
        for finding in findings
    )

    security_context = retriever.retrieve_context(query)

    compact_findings = []

    for finding in findings:
        compact_findings.append({
            "path": finding.get("path"),
            "check_id": finding.get("check_id"),
            "line": finding.get("start", {}).get("line"),
            "severity": finding.get("extra", {}).get("severity"),
            "message": finding.get("extra", {}).get("message")
        })

    client = OpenAI(
        api_key=api_key,
        base_url="https://api.groq.com/openai/v1"
    )

    prompt = f"""
You are a code security reviewer analyzing a GitHub Pull Request.

Review ONLY the supplied Semgrep findings.

Return valid JSON using this structure:
{{
    "summary": "Short overall PR security summary",
    "findings": [
        {{
            "path": "Exact file path",
            "check_id": "Exact Semgrep check_id",
            "line": 1,
            "explanation": "Explain the problem",
            "impact": "Explain why it matters",
            "fix": "Suggest a possible fix"
        }}
    ]
}}

Rules:
- Use the exact path, check_id and line from Semgrep.
- Never add new findings.
- Never mix code between different files.
- Do not invent vulnerabilities.
- Use security documentation when relevant.
- Return valid JSON only.

SECURITY DOCUMENTATION:
{security_context}

RELEVANT CODE FROM THE PULL REQUEST:
{code_context}

SEMGREP FINDINGS:
{json.dumps(compact_findings)}
"""

    response = client.chat.completions.create(
        model="openai/gpt-oss-120b",
        messages=[
            {"role": "user", "content": prompt}
        ],
        response_format={"type": "json_object"}
    )

    ai_response = response.choices[0].message.content

    return validate_ai_review(
        ai_response,
        findings
    )
