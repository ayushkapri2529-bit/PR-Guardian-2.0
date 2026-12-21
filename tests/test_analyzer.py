from analyzer.code_analyzer import analyze_code


def test_detects_hardcoded_password():
    findings = analyze_code('password = "admin123"')
    assert len(findings) > 0


def test_detects_hardcoded_api_key():
    findings = analyze_code('api_key = "abc123secret"')
    assert len(findings) > 0


def test_detects_single_quoted_password():
    findings = analyze_code("password = 'admin123'")
    assert len(findings) > 0


def test_allows_environment_variable():
    code = 'import os\npassword = os.getenv("PASSWORD")'
    findings = analyze_code(code)
    assert len(findings) == 0


def test_allows_normal_username():
    findings = analyze_code('username = "ayush"')
    assert len(findings) == 0