# PR Guardian 2.0
🚀 **Live Demo:** [Try PR Guardian 2.0](https://pr-guardian-20-gvskxqydrqfaig2cqhx2ih.streamlit.app)

### AI-Powered Pull Request Risk Analysis and Code Review Platform

PR Guardian 2.0 is a Python-based security analysis tool that helps developers identify potential security issues in code and GitHub Pull Requests.

It combines **Semgrep static analysis, risk scoring, AI-powered explanations, and Retrieval-Augmented Generation (RAG)** to provide developers with security findings and suggested fixes.

## Features

- **Static Code Analysis:** Uses Semgrep and custom Python security rules to detect potential vulnerabilities.
- **Risk Assessment:** Calculates a risk score based on the severity and type of detected findings.
- **AI-Powered Code Review:** Uses Groq's GPT-OSS-120B model to explain detected security issues, their impact, and possible fixes.
- **RAG Integration:** Uses ChromaDB and embeddings to retrieve relevant security documentation and provide additional context to the AI reviewer.
- **AI Guardrails:** Validates AI-generated findings against the original Semgrep findings to reduce unsupported results.
- **GitHub Pull Request Analysis:** Fetches changed files from GitHub Pull Requests using the GitHub REST API.
- **Changed-Line Analysis:** Focuses analysis on added or modified lines when GitHub diff information is available.
- **Production and Test Separation:** Separates production code findings from test-file findings.
- **PR-Level Analysis:** Combines findings from multiple files to provide an overall Pull Request security assessment.
- **Evaluation and Testing:** Includes automated tests and security test cases to check detection and AI validation behaviour.
- **Interactive Dashboard:** Provides a Streamlit interface to view findings, risk scores, AI explanations, and suggested fixes.

## How It Works

1. The user submits Python code or a GitHub Pull Request.
2. PR Guardian retrieves the relevant code and changed-line information.
3. Semgrep scans the code using built-in and custom security rules.
4. Detected findings are passed to the risk assessment module.
5. Relevant code snippets are extracted around the detected issues.
6. The RAG module retrieves relevant security documentation from ChromaDB.
7. The retrieved documentation, code snippets, and Semgrep findings are provided to the Groq LLM.
8. AI guardrails validate the generated review against the original findings.
9. The dashboard displays the final security assessment.

## Architecture

```text
                 User Input
                     |
          ------------------------
          |                      |
      Paste Code           GitHub Pull Request
          |                      |
          |                 GitHub API
          |                      |
          ----------- ------------
                     |
              Code Analysis
                     |
                  Semgrep
                     |
             Security Findings
                     |
              Risk Assessment
                     |
          ------------------------
          |                      |
     Code Snippets          RAG Retrieval
          |                      |
          |                   ChromaDB
          |                      |
          ----------- ------------
                     |
                Groq LLM
             (GPT-OSS-120B)
                     |
               AI Guardrails
                     |
              Final AI Review
                     |
              Streamlit Dashboard
```

## Technology Stack

| Technology | Purpose |
|---|---|
| Python | Main programming language |
| Streamlit | Interactive dashboard |
| Semgrep | Static code analysis |
| Groq API | AI-powered code review |
| GPT-OSS-120B | Language model used for review |
| ChromaDB | Vector database for security knowledge |
| Embeddings | Semantic retrieval of relevant documentation |
| GitHub REST API | Pull Request and file retrieval |
| Requests | HTTP requests |
| Pytest | Automated testing |
| python-dotenv | Environment variable management |

## Project Structure

```text
PR-Guardian-2.0/
│
├── ai_review/
│   ├── reviewer.py
│   └── guardrails.py
│
├── rag/
│   ├── knowledge_base.py
│   ├── retriever.py
│   └── add_knowledge.py
│
├── rules/
│   └── custom-python.yml
│
├── tests/
│
├── app.py
├── requirements.txt
├── .env
└── README.md
```

## Installation and Setup

### 1. Clone the repository

```bash
git clone <your-repository-url>
cd PR-Guardian-2.0
```

### 2. Create a virtual environment

```bash
python -m venv .venv
```

Activate it:

**macOS / Linux**

```bash
source .venv/bin/activate
```

**Windows**

```bash
.venv\Scripts\activate
```

### 3. Install dependencies

```bash
pip install -r requirements.txt
```

### 4. Configure environment variables

Create a `.env` file in the project root:

```env
GROQ_API_KEY=your_groq_api_key
GITHUB_TOKEN=your_github_token
```

Never commit your API keys or tokens to GitHub.

### 5. Initialize the security knowledge base

```bash
python -m rag.add_knowledge
```

### 6. Run the application

```bash
streamlit run app.py
```

## Running Tests

Run the automated test suite:

```bash
pytest -v
```

## Risk Assessment

PR Guardian uses a heuristic risk-scoring system based on detected findings.

| Risk Score | Risk Level |
|---|---|
| 0–34 | Low |
| 35–69 | Medium |
| 70–100 | High |

The score considers finding severity and certain critical security rules. It is a prioritization aid, not a formal security guarantee.

## Current Limitations

- Currently focused on Python code analysis.
- GitHub analysis is limited to a maximum of 10 Python files per Pull Request.
- Changed-line analysis depends on GitHub diff information being available.
- The RAG knowledge base currently contains a small collection of manually added security documents.
- AI-generated explanations and fixes should be reviewed by a developer.
- A low risk score does not guarantee that the code is free from vulnerabilities.

## Future Improvements

- Support for additional programming languages.
- Expand the security documentation knowledge base.
- Improve vulnerability detection and reduce false positives.
- Add more comprehensive evaluation datasets.
- Improve GitHub Pull Request integration.
- Deploy the application for public access.

## Disclaimer

PR Guardian 2.0 is an educational and developer-assistance project. It is not a replacement for professional security audits or comprehensive application security testing.
