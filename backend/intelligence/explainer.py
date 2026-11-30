"""Deterministic, beginner-friendly explanations.

No model is involved: the same finding always produces the same explanation,
which is what makes the report auditable. An optional AI investigation can add
colour on top, but it never replaces this text.
"""

from __future__ import annotations

from dataclasses import dataclass

from backend.analysis.base import RawFinding
from backend.intelligence.evidence import cwe_info


@dataclass(frozen=True)
class Explanation:
    why_it_matters: str
    remediation: str


CATEGORY_EXPLANATIONS: dict[str, Explanation] = {
    "sql-injection": Explanation(
        why_it_matters=(
            "The database receives one string that mixes the query template with runtime values. Values are "
            "data, but once they are glued into the query text they are parsed as SQL. A quote character in a "
            "username or an id from a URL is enough for an attacker to terminate the intended condition and "
            "append their own, which can read other tenants' rows, bypass a login check, or drop tables."
        ),
        remediation=(
            "1. Send the query and the values separately: use the driver's placeholders (sqlite/psycopg use "
            "'?', '?' with sqlite3, '%s' with psycopg, ':name' with SQLAlchemy) and pass a tuple/dict of values.\n"
            "2. Never build SQL with f-strings, % formatting, .format() or +.\n"
            "3. For dynamic identifiers (table/column names, ORDER BY), validate against an explicit allow-list "
            "instead of binding them - placeholders cannot represent identifiers.\n\n"
            "    cursor.execute('SELECT * FROM users WHERE email = ?', (email,))\n"
            "    cursor.execute('SELECT * FROM users WHERE id = %s', (user_id,))"
        ),
    ),
    "code-execution": Explanation(
        why_it_matters=(
            "eval(), exec() and compile() interpret a string as live code with the privileges of your process. "
            "If any part of that string is influenced by a request, file, environment variable or database "
            "value, the attacker stops supplying data and starts supplying code - which is full remote code "
            "execution, not a parsing bug."
        ),
        remediation=(
            "1. Replace the dynamic call with the concrete logic it was standing in for: a dict of allowed "
            "operations, a match statement, or a parser (ast.literal_eval for constants, json.loads for data).\n"
            "2. If expressions must be evaluated, use a restricted evaluator with an explicit allow-list of "
            "nodes and no builtins.\n"
            "3. Never pass request data, filenames or config values into eval/exec.\n\n"
            "    value = ast.literal_eval(raw)        # constants only\n"
            "    ops = {'add': add, 'sub': sub}; ops[op](a, b)   # explicit dispatch"
        ),
    ),
    "unsafe-deserialization": Explanation(
        why_it_matters=(
            "pickle, marshal, dill and unsafe YAML do not just read data - they reconstruct objects, and object "
            "reconstruction can call __reduce__ or run YAML tags such as !!python/object/apply. A payload that "
            "reaches these loaders is therefore arbitrary code execution during parsing, before your code even "
            "looks at the result."
        ),
        remediation=(
            "1. Use a data-only format for anything crossing a trust boundary: json, or YAML with "
            "yaml.safe_load.\n"
            "2. If pickle is unavoidable for internal caches, sign the payload (HMAC) and verify the signature "
            "before loading, and never accept pickles from users or the network.\n"
            "3. Where you need richer types, validate with Pydantic after json.loads instead of trusting the "
            "deserializer.\n\n"
            "    data = yaml.safe_load(raw)\n"
            "    data = json.loads(raw)"
        ),
    ),
    "command-injection": Explanation(
        why_it_matters=(
            "With shell=True (or os.system) the command line is handed to /bin/sh or cmd.exe, which treats "
            "characters like ; | & $() ` as instructions. Interpolated input therefore stops being an argument "
            "and becomes additional commands running as your service account."
        ),
        remediation=(
            "1. Pass an argument list and keep shell=False so no shell parses the string.\n"
            "2. Validate/normalize each argument (allow-list pattern, integer, enum) before use.\n"
            "3. Prefer a library over a subprocess call where one exists (e.g. shutil, pathlib, requests).\n"
            "4. Set check=True and a timeout so failures surface instead of being ignored.\n\n"
            "    subprocess.run(['ping', '-c', '1', host], shell=False, check=True, timeout=10)"
        ),
    ),
    "weak-crypto": Explanation(
        why_it_matters=(
            "MD5 and SHA-1 are fast and collision-broken. For integrity or signatures an attacker can craft a "
            "second input with the same digest. For passwords the speed is the real problem: a GPU tests "
            "billions of MD5 guesses per second, so a stolen hash table is effectively plaintext. Unsalted "
            "hashes are also defeated by precomputed rainbow tables."
        ),
        remediation=(
            "1. Integrity/checksums: use hashlib.sha256 (or blake2b) instead of md5/sha1.\n"
            "2. Passwords: use a salted, slow KDF - argon2-cffi, bcrypt, or hashlib.scrypt/pbkdf2_hmac with a "
            "per-user random salt and a work factor you can raise over time.\n"
            "3. Verify with hmac.compare_digest, never ==, when comparing digests or tokens.\n\n"
            "    import hashlib, secrets\n"
            "    salt = secrets.token_bytes(16)\n"
            "    digest = hashlib.pbkdf2_hmac('sha256', password.encode(), salt, 600_000)"
        ),
    ),
    "insecure-random": Explanation(
        why_it_matters=(
            "The random module is a Mersenne Twister: a deterministic PRNG seeded from the clock. Observing a "
            "few outputs is enough to reconstruct its internal state and predict every future value, so tokens, "
            "password-reset codes, salts or session ids generated with it are guessable."
        ),
        remediation=(
            "1. Use the secrets module for anything security-relevant: secrets.token_urlsafe(32), "
            "secrets.token_hex(16), secrets.choice(allow_list).\n"
            "2. Keep random for simulations, sampling and jitter where unpredictability is not a requirement.\n"
            "3. For numeric OTPs, generate with secrets.randbelow and compare with hmac.compare_digest.\n\n"
            "    token = secrets.token_urlsafe(32)"
        ),
    ),
    "hardcoded-secret": Explanation(
        why_it_matters=(
            "A literal credential in source is copied into git history, CI logs, container layers, backups and "
            "every developer laptop. Deleting the line later does not remove it from history, and it cannot be "
            "rotated per environment. Anyone who can read the repository - or a fork, a pasted stack trace, or "
            "an npm-style tarball - has the live secret."
        ),
        remediation=(
            "1. Load the value from the environment or a secret manager at runtime: "
            "os.environ.get('API_KEY') with the value injected by the platform.\n"
            "2. Add the real value to your secret store and rotate the exposed credential now - assume it is "
            "compromised.\n"
            "3. Fail fast if the variable is missing rather than silently falling back to a default.\n"
            "4. Scrub history (git filter-repo / BFG) if the secret was ever pushed.\n\n"
            "    API_KEY = os.environ.get('API_KEY')\n"
            "    if not API_KEY:\n"
            "        raise RuntimeError('API_KEY is not configured')"
        ),
    ),
    "insecure-transport": Explanation(
        why_it_matters=(
            "With verify=False the client accepts any certificate, including a self-signed one from a "
            "man-in-the-middle. TLS then encrypts the traffic but no longer proves who you are talking to, so "
            "credentials and payloads can be read and modified in transit."
        ),
        remediation=(
            "1. Remove verify=False and fix the trust store instead (install the corporate CA bundle and point "
            "REQUESTS_CA_BUNDLE / SSL_CERT_FILE at it).\n"
            "2. If a specific internal host uses a private CA, pass verify='/path/to/ca.pem' rather than "
            "disabling verification globally.\n"
            "3. Pin a minimum TLS version where the client exposes it."
        ),
    ),
    "vulnerable-dependency": Explanation(
        why_it_matters=(
            "The pinned version has a published advisory, so the vulnerable code path ships with your "
            "application. Dependency issues are attractive targets because exploitation is usually a single "
            "crafted request against a known route, and scanners on the internet probe for these versions "
            "continuously."
        ),
        remediation=(
            "1. Upgrade to a fixed release (see the fix versions in the finding) and re-run the test suite.\n"
            "2. If no fix exists, remove the dependency, isolate the vulnerable feature, or apply the upstream "
            "patch as a local build.\n"
            "3. Pin exact versions with hashes and add pip-audit to CI so new advisories fail the build."
        ),
    ),
    "insecure-temp-file": Explanation(
        why_it_matters=(
            "A predictable temporary filename can be pre-created or swapped by another local user between the "
            "check and the write, letting them read or replace your data (a symlink race)."
        ),
        remediation=(
            "1. Use tempfile.NamedTemporaryFile / mkstemp / TemporaryDirectory, which create the file "
            "atomically with an unpredictable name and safe permissions.\n"
            "2. Never build temp paths from user input or fixed names in a shared directory."
        ),
    ),
    "error-handling": Explanation(
        why_it_matters=(
            "Swallowing an exception (try/except/pass or continue) hides authentication failures, partial "
            "writes and parser errors. The process keeps running in an unknown state, which is how "
            "'fail-open' security bugs appear."
        ),
        remediation=(
            "1. Catch the narrowest exception you can actually handle, and log it with context.\n"
            "2. For security checks, fail closed: deny by default when the check cannot complete.\n"
            "3. Re-raise or convert to a domain error when the caller cannot continue safely."
        ),
    ),
    "debug-config": Explanation(
        why_it_matters=(
            "Debug mode exposes stack traces, settings and sometimes an interactive console. In production that "
            "is both an information leak and, for frameworks with a debugger console, remote code execution."
        ),
        remediation=(
            "1. Drive debug from configuration that defaults to False: debug=os.environ.get('APP_DEBUG') == '1'.\n"
            "2. Ensure production settings disable reloaders, verbose errors and interactive consoles."
        ),
    ),
    "obfuscation": Explanation(
        why_it_matters=(
            "Bidirectional Unicode control characters can make source code display in a different order than "
            "the compiler reads it ('trojan source'), hiding logic from reviewers."
        ),
        remediation=(
            "1. Remove the control characters and commit the file again.\n"
            "2. Enable a linter/CI check that rejects bidirectional overrides in source."
        ),
    ),
    "general-security": Explanation(
        why_it_matters=(
            "The analyzer flagged a pattern that weakens a security control in this context. Review the exact "
            "line and decide whether the risky path is reachable with untrusted input."
        ),
        remediation=(
            "1. Read the flagged line and trace where its inputs come from.\n"
            "2. Replace the risky primitive with the safe equivalent for the library in use.\n"
            "3. Add a regression test that exercises the untrusted-input path."
        ),
    ),
    # -- Verify pillar (no CWE: these are correctness defects, not weaknesses) --
    "unverified_api_reference": Explanation(
        why_it_matters=(
            "The code imports or calls a name that does not exist in this repository, in the Python standard "
            "library, or in a declared dependency. Nothing here executed the code: the repository's own AST "
            "symbol index was compared with the import graph. An invented name is the signature of generated "
            "code that was never run, and it fails at import time or at the first call - it can also mask a "
            "missing intent, such as a security check that was supposed to exist."
        ),
        remediation=(
            "1. Pick a name that exists: use one of the closest symbols quoted in the evidence, or define the "
            "missing function/class before referencing it.\n"
            "2. If the symbol lives in a third-party package, add that package to requirements.txt or "
            "pyproject.toml so the dependency is declared and installable.\n"
            "3. If the module path is wrong, correct it against the real file layout.\n"
            "4. Re-run `codeguard verify .` after the edit: the import must resolve from a real definition."
        ),
    ),
}

RULE_EXPLANATIONS: dict[str, Explanation] = {
    "CG-SQLI": CATEGORY_EXPLANATIONS["sql-injection"],
    "B608": Explanation(
        why_it_matters=(
            "Bandit's B608 fires when a SQL string is assembled from multiple parts. The database parses the "
            "resulting text as a query, so any interpolated value can change the query's logic."
        ),
        remediation=(
            "Use driver placeholders and pass values as a separate tuple: "
            "cursor.execute('SELECT * FROM t WHERE id = ?', (row_id,)). Validate identifiers against an "
            "allow-list because placeholders cannot represent table or column names."
        ),
    ),
    "CG-EXEC": CATEGORY_EXPLANATIONS["code-execution"],
    "B307": Explanation(
        why_it_matters=(
            "eval() compiles and runs a string as Python. Any attacker influence over that string is arbitrary "
            "code execution with your process's permissions."
        ),
        remediation=(
            "Replace eval with ast.literal_eval for constants, json.loads for data, or an explicit dispatch "
            "table for dynamic behaviour."
        ),
    ),
    "B102": CATEGORY_EXPLANATIONS["code-execution"],
    "CG-YAML": CATEGORY_EXPLANATIONS["unsafe-deserialization"],
    "CG-PICKLE": CATEGORY_EXPLANATIONS["unsafe-deserialization"],
    "B506": Explanation(
        why_it_matters=(
            "yaml.load without SafeLoader can instantiate arbitrary Python objects via YAML tags, which "
            "executes code during parsing."
        ),
        remediation=("Use yaml.safe_load(data). If you need custom tags, use a SafeLoader subclass with only the constructors you need."),
    ),
    "B301": CATEGORY_EXPLANATIONS["unsafe-deserialization"],
    "B403": CATEGORY_EXPLANATIONS["unsafe-deserialization"],
    "CG-CMDI": CATEGORY_EXPLANATIONS["command-injection"],
    "CG-OSCMD": CATEGORY_EXPLANATIONS["command-injection"],
    "B602": Explanation(
        why_it_matters=(
            "shell=True hands the command string to the OS shell, where ; | && $() and backticks are operators. "
            "Interpolated input therefore injects commands."
        ),
        remediation=(
            "Pass an argument list with shell=False: subprocess.run(['git', 'log', '-n', str(count)], check=True). "
            "Validate each dynamic argument against an allow-list."
        ),
    ),
    "B605": CATEGORY_EXPLANATIONS["command-injection"],
    "CG-WEAKHASH": CATEGORY_EXPLANATIONS["weak-crypto"],
    "B303": CATEGORY_EXPLANATIONS["weak-crypto"],
    "B324": CATEGORY_EXPLANATIONS["weak-crypto"],
    "CG-RANDOM": CATEGORY_EXPLANATIONS["insecure-random"],
    "CG-SECRET": CATEGORY_EXPLANATIONS["hardcoded-secret"],
    "B105": CATEGORY_EXPLANATIONS["hardcoded-secret"],
    "B106": CATEGORY_EXPLANATIONS["hardcoded-secret"],
    "B107": CATEGORY_EXPLANATIONS["hardcoded-secret"],
    "CG-TLS": CATEGORY_EXPLANATIONS["insecure-transport"],
    "B108": CATEGORY_EXPLANATIONS["insecure-temp-file"],
    "B110": CATEGORY_EXPLANATIONS["error-handling"],
    "B112": CATEGORY_EXPLANATIONS["error-handling"],
    "B201": CATEGORY_EXPLANATIONS["debug-config"],
    "B613": CATEGORY_EXPLANATIONS["obfuscation"],
}


def explain(finding: RawFinding) -> Explanation:
    """Resolve deterministic guidance for a raw finding."""
    if finding.rule_id in RULE_EXPLANATIONS:
        base = RULE_EXPLANATIONS[finding.rule_id]
    else:
        base = CATEGORY_EXPLANATIONS.get(finding.category, CATEGORY_EXPLANATIONS["general-security"])

    if finding.pillar == "verify":
        # A hallucinated symbol is a correctness defect, so quoting a CWE would
        # imply a weakness classification the evidence does not support.
        return Explanation(why_it_matters=base.why_it_matters, remediation=base.remediation)

    cwe = cwe_info(finding.cwe_id)
    why = f"{base.why_it_matters}\n\nClassification: {cwe.id} - {cwe.name}."
    remediation = base.remediation
    hint = finding.extra.get("remediation_hint") if finding.extra else None
    if hint:
        remediation = f"{remediation}\n\nAdvisory guidance: {hint}"
    return Explanation(why_it_matters=why, remediation=remediation)
