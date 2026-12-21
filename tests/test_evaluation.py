
from analyzer.code_analyzer import analyze_code


dataset = [
    # Vulnerable cases

    {
        "name": "Eval injection",
        "code": 'user_input = input()\nresult = eval(user_input)',
        "expected": 1
    },
    {
        "name": "Eval with variable",
        "code": 'data = input()\noutput = eval(data)',
        "expected": 1
    },
    {
        "name": "Command injection",
        "code": 'import subprocess\nuser_input = input()\nsubprocess.call("cat " + user_input, shell=True)',
        "expected": 1
    },
    {
        "name": "Subprocess shell true",
        "code": 'import subprocess\nsubprocess.run("ls", shell=True)',
        "expected": 1
    },
    {
        "name": "SQL injection",
        "code": 'import sqlite3\nuser_id = input()\nconn = sqlite3.connect("users.db")\nquery = "SELECT * FROM users WHERE id = " + user_id\nconn.execute(query)',
        "expected": 1
    },
    {
        "name": "Hardcoded password",
        "code": 'password = "admin123"',
        "expected": 1
    },
    {
        "name": "Single quoted password",
        "code": "password = 'admin123'",
        "expected": 1
    },
    {
        "name": "Hardcoded API key",
        "code": 'api_key = "123456789abcdef"',
        "expected": 1
    },
    {
        "name": "Hardcoded secret",
        "code": 'secret = "my_secret_password_123"',
        "expected": 1
    },
    {
        "name": "Hardcoded database password",
        "code": 'db_password = "root12345"',
        "expected": 1
    },
    {
        "name": "Hardcoded admin password",
        "code": 'admin_password = "superadmin"',
        "expected": 1
    },
    {
        "name": "Hardcoded access token",
        "code": 'access_token = "abcdef123456789"',
        "expected": 1
    },
    {
        "name": "Eval user data",
        "code": 'value = input("Enter value: ")\nresult = eval(value)',
        "expected": 1
    },
    {
        "name": "Shell command execution",
        "code": 'import subprocess\ncommand = input()\nsubprocess.Popen(command, shell=True)',
        "expected": 1
    },
    {
        "name": "SQL query concatenation",
        "code": 'import sqlite3\nname = input()\nconn = sqlite3.connect("test.db")\nconn.execute("SELECT * FROM users WHERE name = " + name)',
        "expected": 1
    },

    # Safe cases

    {
        "name": "Safe average calculation",
        "code": 'def calculate_average(numbers):\n    return sum(numbers) / len(numbers)',
        "expected": 0
    },
    {
        "name": "Safe greeting",
        "code": 'name = input("Enter your name: ")\nprint("Hello", name)',
        "expected": 0
    },
    {
        "name": "Environment variable password",
        "code": 'import os\npassword = os.getenv("PASSWORD")',
        "expected": 0
    },
    {
        "name": "Normal username",
        "code": 'username = "ayush"\nprint(username)',
        "expected": 0
    },
    {
        "name": "Safe addition",
        "code": 'a = 10\nb = 20\nprint(a + b)',
        "expected": 0
    },
    {
        "name": "Safe list sorting",
        "code": 'numbers = [5, 2, 8, 1]\nnumbers.sort()',
        "expected": 0
    },
    {
        "name": "Safe function",
        "code": 'def greet(name):\n    return "Hello " + name',
        "expected": 0
    },
    {
        "name": "Safe file reading",
        "code": 'with open("data.txt", "r") as file:\n    content = file.read()',
        "expected": 0
    },
    {
        "name": "Safe dictionary",
        "code": 'student = {"name": "Ayush", "age": 20}\nprint(student["name"])',
        "expected": 0
    },
    {
        "name": "Safe loop",
        "code": 'for i in range(10):\n    print(i)',
        "expected": 0
    },
    {
        "name": "Safe input handling",
        "code": 'age = int(input("Enter age: "))\nprint(age)',
        "expected": 0
    },
    {
        "name": "Safe SQL parameter",
        "code": 'import sqlite3\nconn = sqlite3.connect("users.db")\nconn.execute("SELECT * FROM users WHERE id = ?", (user_id,))',
        "expected": 0
    },
    {
        "name": "Safe subprocess without shell",
        "code": 'import subprocess\nsubprocess.run(["ls", "-l"], shell=False)',
        "expected": 0
    },
    {
        "name": "Safe password from environment",
        "code": 'import os\nsecret = os.environ.get("API_SECRET")',
        "expected": 0
    },
    {
        "name": "Safe string formatting",
        "code": 'name = "Ayush"\nmessage = f"Hello {name}"\nprint(message)',
        "expected": 0
    }
]


def calculate_metrics(tp, fp, fn, tn):
    precision = tp / (tp + fp) if tp + fp else 0
    recall = tp / (tp + fn) if tp + fn else 0

    f1 = (
        2 * precision * recall / (precision + recall)
        if precision + recall else 0
    )

    false_positive_rate = fp / (fp + tn) if fp + tn else 0

    return {
        "precision": precision,
        "recall": recall,
        "f1_score": f1,
        "false_positive_rate": false_positive_rate
    }


def run_evaluation():
    tp = fp = fn = tn = 0
    failed_cases = []

    for sample in dataset:
        findings = analyze_code(sample["code"])
        predicted = 1 if findings else 0
        expected = sample["expected"]

        if expected == 1 and predicted == 1:
            tp += 1
        elif expected == 0 and predicted == 1:
            fp += 1
            failed_cases.append(sample["name"])
        elif expected == 1 and predicted == 0:
            fn += 1
            failed_cases.append(sample["name"])
        else:
            tn += 1

        status = "Detected" if predicted else "Not detected"
        print(f"{sample['name']}: {status}")

    metrics = calculate_metrics(tp, fp, fn, tn)

    print("\nEvaluation Results")
    print("------------------")
    print("Total Cases:", len(dataset))
    print("True Positives:", tp)
    print("False Positives:", fp)
    print("False Negatives:", fn)
    print("True Negatives:", tn)

    for name, value in metrics.items():
        print(f"{name}: {value * 100:.2f}%")

    print("\nFailed Cases:")
    if failed_cases:
        for case in failed_cases:
            print("-", case)
    else:
        print("None")


if __name__ == "__main__":
    run_evaluation()
