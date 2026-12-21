
import ast
import streamlit as st
from urllib.parse import urlparse

from analyzer.code_analyzer import analyze_code
from analyzer.risk_assessor import calculate_risk
from ai_review.reviewer import review_findings
from integrations.github_client import GitHubClient


st.set_page_config(
    page_title="PR Guardian 2.0",
    page_icon="🛡️",
    layout="wide"
)
st.markdown("""
<style>
    .block-container {
        max-width: 1250px;
        padding-top: 1.5rem;
        padding-bottom: 2rem;
    }

    h1 { font-size: 2rem !important; }
    h2 { font-size: 1.5rem !important; }
    h3 { font-size: 1.15rem !important; }

    [data-testid="stMetricValue"] { font-size: 1.65rem; }
    [data-testid="stMetricLabel"] { font-size: 0.9rem; }

    .stButton button {
        min-height: 2.5rem;
        font-size: 0.95rem;
    }

    [data-testid="stAlert"] {
        padding: 0.65rem 0.9rem;
    }
</style>
""", unsafe_allow_html=True)


# ---------------------------------
# HELPER FUNCTIONS
# ---------------------------------



def is_valid_python_code(code):
    """Reject invalid Python syntax and plain text entered as code."""
    try:
        tree = ast.parse(code)
    except SyntaxError:
        return False

    if not tree.body:
        return False

    # A lone bare name/constant (for example, "hello") is valid syntax,
    # but is usually accidental plain-text input.
    meaningful_nodes = [
        node for node in tree.body
        if not (
            isinstance(node, ast.Expr)
            and isinstance(node.value, (ast.Name, ast.Constant))
        )
    ]

    return bool(meaningful_nodes) or any(
        isinstance(node, ast.Expr) and isinstance(node.value, ast.Call)
        for node in tree.body
    )


def is_test_file(filename):

    path = filename.lower().replace("\\", "/")
    parts = path.split("/")

    return (
        "tests" in parts
        or "test" in parts
        or parts[-1].startswith("test_")
        or parts[-1].endswith("_test.py")
    )



def get_severity_counts(findings):
    """Count findings by severity without changing the original findings."""
    counts = {"ERROR": 0, "WARNING": 0, "INFO": 0}

    for finding in findings:
        severity = finding.get("extra", {}).get("severity", "INFO").upper()

        if severity not in counts:
            severity = "INFO"

        counts[severity] += 1

    return counts


def display_severity_summary(findings):
    """Show severity totals and a simple chart."""
    counts = get_severity_counts(findings)

    col1, col2, col3 = st.columns(3)
    col1.metric("High severity", counts["ERROR"])
    col2.metric("Warnings", counts["WARNING"])
    col3.metric("Informational", counts["INFO"])

    if sum(counts.values()) > 0:
        st.caption("Findings by severity")
        st.bar_chart({"Findings": counts}, height=160)
    else:
        st.caption("No findings to display in the severity chart.")


def display_file_summary(findings):
    """Show how many findings were reported for each affected file."""
    file_counts = {}

    for finding in findings:
        filename = finding.get("path", "Unknown")
        file_counts[filename] = file_counts.get(filename, 0) + 1

    if not file_counts:
        st.info("No affected files to summarize.")
        return

    st.markdown("**Findings by file**")
    sorted_files = dict(
        sorted(file_counts.items(), key=lambda item: item[1], reverse=True)
    )

    st.bar_chart({"Findings": sorted_files}, height=220)

    for filename, count in sorted_files.items():
        st.write(f"- `{filename}` — {count} finding(s)")


def display_findings(findings, category):

    st.subheader(category)

    if not findings:
        st.success("No issues detected.")
        return

    for index, finding in enumerate(findings, start=1):

        extra = finding.get("extra", {})
        location = finding.get("start", {})
        metadata = extra.get("metadata", {})

        title = (
            finding.get("check_id", "Unknown issue")
            .split(".")[-1]
            .replace("-", " ")
            .replace("_", " ")
            .title()
        )

        with st.container(border=True):

            st.markdown(f"### {index}. {title}")

            st.caption(
                f"Severity: {extra.get('severity', 'INFO')} | "
                f"Line: {location.get('line', 'N/A')} | "
                f"File: {finding.get('path', 'Unknown')}"
            )

            st.markdown("**Problem**")

            st.write(
                extra.get(
                    "message",
                    "No description available."
                )
            )

            st.markdown("**Rule**")

            st.code(finding.get("check_id", "Unknown"))

            # CWE REFERENCES
            cwe_list = metadata.get("cwe", [])

            if cwe_list:

                st.markdown("**CWE References**")

                # Convert a single string into a list
                if isinstance(cwe_list, str):
                    cwe_list = [cwe_list]

                for cwe in cwe_list:
                    st.write(f"- {cwe}")

            # REFERENCES
            references = metadata.get("references", [])

            if references:

                if isinstance(references, str):
                    references = [references]

                st.markdown("**References**")

                for reference in references:

                    if isinstance(reference, str):
                        st.markdown(f"- {reference}")


# ---------------------------------
# AI REVIEW DISPLAY
# ---------------------------------

def display_ai_review(ai_review):

    if not ai_review["findings"]:

        st.info("No AI findings to display.")
        return

    st.subheader("AI Security Review")

    st.write(ai_review["summary"])

    for finding in ai_review["findings"]:

        with st.container(border=True):

            st.markdown(f"**Issue:** {finding['check_id']}")

            st.write(f"**File:** {finding['path']}")

            st.write(f"**Line:** {finding['line']}")

            st.write("**Explanation:**")

            st.write(finding["explanation"])

            st.write("**Impact:**")

            st.write(finding["impact"])

            st.write("**Suggested Fix:**")

            st.code(finding["fix"])


# ---------------------------------
# CODE ANALYSIS
# ---------------------------------

def display_analysis(
    code,
    filename="submitted_code.py",
    run_ai=True,
    changed_lines=None
):

    with st.spinner(f"Analyzing {filename}..."):

        findings = analyze_code(code)

        if isinstance(findings, dict):
            findings = findings.get("results", [])

        # Attach filename to every finding
        for finding in findings:
            finding["path"] = filename

        # Filter findings using GitHub changed lines
        if changed_lines is not None:

            findings = [
                finding for finding in findings
                if finding.get("start", {}).get("line") in changed_lines
            ]

    st.success(f"Analysis completed: {filename}")

    if changed_lines is not None:
        st.caption(
            f"Checked {len(changed_lines)} added or modified lines."
        )

    # Summary metrics are based on the findings returned by Semgrep.
    risk_result = calculate_risk(findings) if findings else {
        "score": 0,
        "level": "Low"
    }

    st.markdown("### Security overview")
    col1, col2, col3 = st.columns(3)
    col1.metric("Risk score", f"{risk_result['score']}/100")
    col2.metric("Risk level", risk_result["level"])
    col3.metric("Total findings", len(findings))

    st.caption("Overall risk score")
    st.progress(risk_result["score"] / 100)

    display_severity_summary(findings)
    st.divider()

    display_findings(findings, "Detected Issues")

    if run_ai and findings:
        try:
            with st.spinner("Generating AI security review..."):
                ai_review = review_findings(
                    {filename: code},
                    findings
                )

            display_ai_review(ai_review)

        except Exception as error:
            st.error(f"AI review failed: {error}")

    elif run_ai and not findings:
        st.info("AI review was skipped because no static-analysis findings were detected.")

    return findings


# ---------------------------------
# GITHUB URL PARSER
# ---------------------------------

def parse_github_url(url):

    parsed_url = urlparse(url.strip())

    if parsed_url.netloc.lower() not in (
        "github.com",
        "www.github.com"
    ):

        raise ValueError(
            "Please enter a valid GitHub PR URL."
        )

    parts = parsed_url.path.strip("/").split("/")

    if (
        len(parts) < 4
        or parts[2] != "pull"
        or not parts[3].isdigit()
    ):

        raise ValueError(
            "Expected URL format: "
            "https://github.com/owner/repo/pull/123"
        )

    return parts[0], parts[1], int(parts[3])


# ---------------------------------
# MAIN APPLICATION
# ---------------------------------

st.title("🛡️ PR Guardian 2.0")

st.subheader(
    "AI-Powered Pull Request Risk Analysis"
)

st.write(
    "Analyze Python code, detect potential vulnerabilities "
    "and understand potential security risks."
)


tab1, tab2 = st.tabs([
    "Paste Code",
    "GitHub Pull Request"
])


# =================================
# TAB 1: PASTE CODE
# =================================

with tab1:

    code = st.text_area(
        "Paste your Python code here:",
        height=300,
        placeholder="Paste your Python code..."
    )

    if st.button("Analyze Code", type="primary"):

        if not code.strip():

            st.warning("Please paste some code first.")

        elif not is_valid_python_code(code):

            st.error(
                "Invalid input. Please enter valid Python code, not normal text."
            )

        else:

            try:

                display_analysis(code)

            except Exception as error:

                st.error(
                    f"Analysis failed: {error}"
                )


# =================================
# TAB 2: GITHUB PULL REQUEST
# =================================

with tab2:

    st.subheader(
        "Analyze a GitHub Pull Request"
    )

    github_url = st.text_input(
        "GitHub Pull Request URL",
        placeholder="https://github.com/owner/repo/pull/123"
    )

    github_token = st.text_input(
        "GitHub Personal Access Token (optional)",
        type="password",
        help="Required for private repositories. Do not share your token."
    )

    if st.button("Analyze GitHub PR", type="primary"):

        if not github_url.strip():

            st.warning(
                "Please enter a GitHub PR URL."
            )

        else:

            try:

                # Parse GitHub URL
                owner, repo, pr_number = parse_github_url(
                    github_url
                )

                github = GitHubClient(
                    token=github_token.strip() or None
                )

                # Fetch PR information
                with st.spinner(
                    "Fetching GitHub Pull Request..."
                ):

                    pr = github.get_pull_request(
                        owner,
                        repo,
                        pr_number
                    )

                    changed_files = github.get_pull_request_files(
                        owner,
                        repo,
                        pr_number
                    )

                st.success(
                    "GitHub PR fetched successfully!"
                )

                st.markdown(
                    f"### {pr['title']}"
                )

                st.write(
                    f"**Repository:** {owner}/{repo}"
                )

                st.write(
                    f"**PR Number:** #{pr_number}"
                )

                st.write(
                    f"**Author:** {pr['user']['login']}"
                )

                st.write(
                    f"**State:** {pr['state']}"
                )

                # ---------------------------------
                # SELECT PYTHON FILES
                # ---------------------------------

                python_files = [
                    file for file in changed_files
                    if file.get("filename", "").endswith(".py")
                    and file.get("status") != "removed"
                ]

                if not python_files:

                    st.info(
                        "No Python files found in this PR."
                    )

                else:

                    st.write(
                        f"Python files found: {len(python_files)}"
                    )

                    if len(python_files) > 10:

                        st.warning(
                            "This version analyzes at most "
                            "10 Python files per PR."
                        )

                    python_files = python_files[:10]

                    production_findings = []
                    test_findings = []

                    production_code = {}

                    # ---------------------------------
                    # ANALYZE EACH CHANGED FILE
                    # ---------------------------------

                    for file in python_files:

                        filename = file["filename"]

                        with st.expander(filename, expanded=False):

                            # Fetch complete file content
                            with st.spinner(
                                f"Fetching {filename}..."
                            ):

                                file_content = github.get_file_content(
                                    owner,
                                    repo,
                                    filename,
                                    pr["head"]["sha"]
                                )

                            # Get changed line numbers
                            changed_lines = github.get_changed_lines(
                                file
                            )

                            if changed_lines is None:

                                st.warning(
                                    f"GitHub did not provide a diff for "
                                    f"{filename}. Analyzing the complete "
                                    "file instead."
                                )

                            # Run Semgrep and filter findings
                            findings = display_analysis(
                                file_content,
                                filename,
                                run_ai=False,
                                changed_lines=changed_lines
                            )

                            # Classify production and test files
                            if is_test_file(filename):

                                test_findings.extend(findings)

                            else:

                                production_findings.extend(findings)

                                production_code[filename] = file_content

                    # =================================
                    # OVERALL PR SECURITY SUMMARY
                    # =================================

                    st.divider()

                    st.header(
                        "Overall PR Security Summary"
                    )

                    # ---------------------------------
                    # PRODUCTION RISK
                    # ---------------------------------

                    st.subheader("Production Code Risk")

                    risk_result = calculate_risk(production_findings) if production_findings else {
                        "score": 0,
                        "level": "Low"
                    }

                    total_files = len(python_files)
                    production_file_count = sum(
                        1 for file in python_files
                        if not is_test_file(file.get("filename", ""))
                    )
                    test_file_count = total_files - production_file_count
                    severity_counts = get_severity_counts(production_findings)

                    # Top-level dashboard metrics
                    metric1, metric2, metric3, metric4 = st.columns(4)
                    metric1.metric("Python files analyzed", total_files)
                    metric2.metric("Production findings", len(production_findings))
                    metric3.metric("Test findings", len(test_findings))
                    metric4.metric("Production risk", f"{risk_result['score']}/100")

                    metric5, metric6, metric7, metric8 = st.columns(4)
                    metric5.metric("Risk level", risk_result["level"])
                    metric6.metric("High severity", severity_counts["ERROR"])
                    metric7.metric("Warnings", severity_counts["WARNING"])
                    metric8.metric("Info", severity_counts["INFO"])

                    st.caption("Production risk score")
                    st.progress(risk_result["score"] / 100)

                    st.caption(
                        f"Files analyzed: {production_file_count} production file(s) "
                        f"and {test_file_count} test file(s). "
                        "Test-file findings are excluded from the production risk score."
                    )

                    if production_findings:
                        display_file_summary(production_findings)
                    else:
                        st.success(
                            "No security issues detected in production code."
                        )

                    # ---------------------------------
                    # TEST CODE FINDINGS
                    # ---------------------------------

                    st.subheader(
                        "Test Code Findings"
                    )

                    if test_findings:

                        st.info(
                            f"{len(test_findings)} findings detected "
                            "in test files. These are reported separately "
                            "and excluded from the production risk score."
                        )
                        display_severity_summary(test_findings)
                        display_file_summary(test_findings)

                    else:

                        st.success(
                            "No issues detected in test files."
                        )

                    # =================================
                    # CONSOLIDATED PR AI REVIEW
                    # =================================

                    st.divider()

                    st.header(
                        "Overall PR AI Security Review"
                    )

                    if production_findings:

                        try:

                            with st.spinner(
                                "Generating consolidated PR security review..."
                            ):

                                ai_review = review_findings(
                                    production_code,
                                    production_findings
                                )

                            display_ai_review(ai_review)

                        except Exception as error:

                            st.error(
                                f"AI review failed: {error}"
                            )

                    else:

                        st.success(
                            "No production findings available "
                            "for AI review."
                        )

            except Exception as error:

                st.error(
                    f"GitHub PR analysis failed: {error}"
                )
