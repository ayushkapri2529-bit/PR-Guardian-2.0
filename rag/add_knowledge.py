
from rag.knowledge_base import KnowledgeBase

kb = KnowledgeBase()

documents = [
    """
    SQL Injection:
    SQL injection happens when untrusted user input is directly
    added to an SQL query. Use parameterized queries instead
    of string concatenation.
    """,
    """
    Command Injection:
    Command injection happens when untrusted input is passed
    to system commands. Avoid shell=True and use subprocess
    with a list of arguments.
    """,
    """
    Hardcoded Credentials:
    Passwords, API keys and secret tokens should not be
    directly stored in source code. Use environment variables
    or a secure secrets manager.
    """,
    """
    Eval Injection:
    Using eval() on untrusted input can execute arbitrary
    Python code. Avoid eval() and use safer alternatives.
    """,
    """
    Secure Password Storage:
    Never store passwords in plain text. Use a strong,
    password-hashing algorithm such as Argon2 or bcrypt.
    """,
    """
    Cross-Site Scripting:
    XSS occurs when untrusted content is rendered as
    executable HTML or JavaScript. Escape output and
    sanitize HTML where appropriate.
    """
]

ids = [
    "sql_injection",
    "command_injection",
    "hardcoded_credentials",
    "eval_injection",
    "password_storage",
    "xss"
]

kb.add_documents(documents, ids)

print("Security knowledge added successfully!")
