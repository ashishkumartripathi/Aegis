"""Custom AST rules: each rule fires on the vulnerable shape and stays quiet on the safe one."""

from __future__ import annotations

import pytest

from backend.analysis.custom_ast_rules import analyze_source


def rules(source: str) -> set[tuple[str, int]]:
    return {(finding.rule_id, finding.start_line) for finding in analyze_source("sample.py", source)}


@pytest.mark.parametrize(
    ("source", "expected_rule"),
    [
        ("def f(c, u):\n    c.execute(f\"SELECT * FROM t WHERE n='{u}'\")\n", "CG-SQLI"),
        ("def f(c, u):\n    c.execute(\"SELECT * FROM t WHERE n='%s'\" % u)\n", "CG-SQLI"),
        ("def f(c, u):\n    c.execute(\"SELECT * FROM t WHERE n='\" + u + \"'\")\n", "CG-SQLI"),
        ("def f(c, u):\n    c.execute(\"SELECT * FROM t WHERE n='{}'\".format(u))\n", "CG-SQLI"),
        ("def f(x):\n    return eval(x)\n", "CG-EXEC"),
        ("def f(x):\n    exec(x)\n", "CG-EXEC"),
        ("import pickle\ndef f(b):\n    return pickle.loads(b)\n", "CG-PICKLE"),
        ("import yaml\ndef f(r):\n    return yaml.load(r)\n", "CG-YAML"),
        ("import yaml\ndef f(r):\n    return yaml.load(r, Loader=yaml.Loader)\n", "CG-YAML"),
        ("import subprocess\ndef f(h):\n    subprocess.run('ping ' + h, shell=True)\n", "CG-CMDI"),
        ("import os\ndef f(p):\n    os.system('tar ' + p)\n", "CG-OSCMD"),
        ("import hashlib\ndef f(p):\n    return hashlib.md5(p).hexdigest()\n", "CG-WEAKHASH"),
        ("import hashlib\ndef f(p):\n    return hashlib.new('sha1', p)\n", "CG-WEAKHASH"),
        ("API_KEY = 'abcd1234efgh5678'\n", "CG-SECRET"),
        ("PASSWORD: str = 'hunter2hunter2'\n", "CG-SECRET"),
    ],
)
def test_rule_detects_vulnerable_shape(source: str, expected_rule: str) -> None:
    assert expected_rule in {rule for rule, _line in rules(source)}


@pytest.mark.parametrize(
    "source",
    [
        "def f(c, u):\n    c.execute('SELECT * FROM t WHERE n = ?', (u,))\n",
        "def f(c, u):\n    c.execute('SELECT * FROM t WHERE n = %s', (u,))\n",
        "import yaml\ndef f(r):\n    return yaml.safe_load(r)\n",
        "import hashlib\ndef f(p):\n    return hashlib.sha256(p).hexdigest()\n",
        "import subprocess\ndef f(h):\n    subprocess.run(['ping', h], shell=False, check=True)\n",
        "import os\nAPI_KEY = os.environ.get('API_KEY')\n",
        "import json\ndef f(raw):\n    return json.loads(raw)\n",
        "def f():\n    return 1 + 1\n",
    ],
)
def test_rule_ignores_safe_shape(source: str) -> None:
    assert rules(source) == set()


def test_random_only_flagged_in_security_context() -> None:
    insecure = "import random\ndef make_token():\n    return random.random()\n"
    benign = "import random\ndef simulate():\n    return random.random()\n"
    assert "CG-RANDOM" in {rule for rule, _ in rules(insecure)}
    assert "CG-RANDOM" not in {rule for rule, _ in rules(benign)}


def test_line_numbers_are_exact() -> None:
    source = "import os\n\n\ndef f(p):\n    return os.system(p)\n"
    hits = analyze_source("x.py", source)
    assert [(f.rule_id, f.start_line, f.cwe_id) for f in hits] == [("CG-OSCMD", 5, "CWE-78")]


def test_syntax_error_is_not_fatal() -> None:
    assert analyze_source("broken.py", "def f(:\n") == []


def test_secret_value_is_never_embedded_in_description() -> None:
    secret = "AKIAZ7Q4WJ3XK9LMNPQR"
    hits = analyze_source("x.py", f"AWS_ACCESS_KEY_ID = '{secret}'\n")
    assert hits
    assert all(secret not in finding.description for finding in hits)
