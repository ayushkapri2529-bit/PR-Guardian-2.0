from ai_review.reviewer import review_findings

code = "user_input = input()\nresult = eval(user_input)"

findings = [
    {
        "check_id": "python.lang.security.audit.eval-detected",
        "extra": {
            "severity": "WARNING",
            "message": "Use of eval() detected"
        }
    }
]

result = review_findings(code, findings)

print(result)