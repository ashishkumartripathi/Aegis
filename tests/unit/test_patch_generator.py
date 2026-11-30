"""LibCST patch generation and the pure-Python unified diff applier."""

from __future__ import annotations

import ast
import textwrap

import pytest

from backend.remediation.patch_generator import (
    PatchApplyError,
    apply_unified_diff,
    generate_patch,
    make_unified_diff,
)


def patch(source: str, rule_id: str, line: int, rel_path: str = "sample.py"):
    return generate_patch(rel_path=rel_path, source=source, rule_id=rule_id, category="x", start_line=line)


def test_yaml_load_becomes_safe_load() -> None:
    source = "import yaml\n\ndef load(raw):\n    return yaml.load(raw, Loader=yaml.Loader)\n"
    generated = patch(source, "CG-YAML", 4)
    assert generated is not None
    assert "yaml.safe_load(raw)" in generated.patched_source
    assert "Loader=" not in generated.patched_source
    ast.parse(generated.patched_source)


def test_bandit_rule_id_is_supported() -> None:
    generated = patch("import yaml\nx = yaml.load(raw)\n", "B506", 2)
    assert generated is not None
    assert "safe_load" in generated.patched_source


def test_weak_hash_becomes_sha256() -> None:
    generated = patch("import hashlib\ndef f(p):\n    return hashlib.md5(p).hexdigest()\n", "CG-WEAKHASH", 3)
    assert generated is not None
    assert "hashlib.sha256(p)" in generated.patched_source


def test_weak_hash_new_call_is_rewritten() -> None:
    generated = patch("import hashlib\nh = hashlib.new('sha1', data)\n", "B324", 2)
    assert generated is not None
    assert "hashlib.new('sha256', data)" in generated.patched_source


def test_shell_true_becomes_false() -> None:
    generated = patch("import subprocess\nsubprocess.run(cmd, shell=True)\n", "CG-CMDI", 2)
    assert generated is not None
    assert "shell=False" in generated.patched_source


def test_literal_secret_becomes_env_lookup_and_adds_import() -> None:
    generated = patch("API_KEY = 'abcd1234efgh5678'\n", "CG-SECRET", 1)
    assert generated is not None
    assert "import os" in generated.patched_source
    assert "API_KEY = os.environ.get('API_KEY')" in generated.patched_source
    ast.parse(generated.patched_source)


def test_sql_fstring_becomes_bound_parameter() -> None:
    source = "def f(cur, name):\n    cur.execute(f\"SELECT * FROM users WHERE name = '{name}'\")\n"
    generated = patch(source, "CG-SQLI", 2)
    assert generated is not None
    assert 'cur.execute(\'SELECT * FROM users WHERE name = ?\', (name,))' in generated.patched_source


def test_percent_sql_becomes_bound_parameter() -> None:
    generated = patch("def f(cur, uid):\n    cur.execute('SELECT * FROM t WHERE id = %s' % uid)\n", "B608", 2)
    assert generated is not None
    assert "(uid,)" in generated.patched_source


def test_unsupported_rule_returns_none_instead_of_guessing() -> None:
    assert patch("eval(x)\n", "CG-EXEC", 1) is None
    assert patch("import pickle\npickle.loads(b)\n", "CG-PICKLE", 2) is None
    assert patch("import os\nos.system(cmd)\n", "CG-OSCMD", 2) is None


def test_no_op_when_line_does_not_match() -> None:
    assert patch("import yaml\nx = yaml.load(raw)\n", "CG-YAML", 1) is None


def test_formatting_and_comments_are_preserved() -> None:
    source = textwrap.dedent(
        """\
        import yaml

        # important comment
        def load(raw):
            return yaml.load(raw)  # trailing note
        """
    )
    generated = patch(source, "CG-YAML", 5)
    assert generated is not None
    assert "# important comment" in generated.patched_source
    assert "# trailing note" in generated.patched_source
    assert generated.patched_source.count("\n") == source.count("\n")


def test_diff_roundtrip_and_context_strictness() -> None:
    source = "import yaml\nx = yaml.load(raw)\n"
    generated = patch(source, "CG-YAML", 2)
    assert generated is not None
    assert apply_unified_diff(source, generated.unified_diff) == generated.patched_source

    with pytest.raises(PatchApplyError):
        apply_unified_diff("import yaml\nx = yaml.load(other)\n", generated.unified_diff)


def test_empty_and_malformed_diffs_are_rejected() -> None:
    with pytest.raises(PatchApplyError):
        apply_unified_diff("a\n", "")
    with pytest.raises(PatchApplyError):
        apply_unified_diff("a\n", "not a diff\n")


def test_make_unified_diff_headers_are_relative() -> None:
    diff = make_unified_diff("a\n", "b\n", "pkg/mod.py")
    assert "--- a/pkg/mod.py" in diff
    assert "+++ b/pkg/mod.py" in diff
