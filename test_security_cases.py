
# PR Guardian 2.0 - Security Test Cases

from analyzer.code_analyzer import analyze_code


# TEST 1: Hardcoded password (Expected: Vulnerability)
def test_hardcoded_password():
    code = '''
password = "admin123"
'''
    findings = analyze_code(code)

    assert len(findings) > 0


# TEST 2: Safe code (Expected: No vulnerability)
def test_safe_code():
    code = '''
def calculate_total():
    numbers = [10, 20, 30]
    return sum(numbers)
'''
    findings = analyze_code(code)

    assert len(findings) == 0


# TEST 3: Dangerous eval usage (Expected: Vulnerability)
def test_unsafe_eval():
    code = '''
def calculate():
    user_input = input("Enter expression: ")
    result = eval(user_input)
    return result
'''
    findings = analyze_code(code)

    assert any(
        "eval" in finding.get("check_id", "").lower()
        for finding in findings
    )


# TEST 4: Safe alternative to eval (Expected: No vulnerability)
def test_safe_alternative():
    code = '''
import ast

def calculate():
    user_input = "10"
    result = ast.literal_eval(user_input)
    return result
'''
    findings = analyze_code(code)

    assert not any(
        "eval" in finding.get("check_id", "").lower()
        for finding in findings
    )
