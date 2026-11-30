# Ground truth: `fixtures/vulnerable_sample`

Labelled weaknesses used by `tests/integration/test_end_to_end.py`. Line numbers are
asserted by the tests, so keep this table in sync with the sources.

| ID | File | Line | Category | Expected detection |
|----|------|------|----------|--------------------|
| VULN-01 | app.py | 29 | sql-injection | custom-ast `CG-SQLI`, bandit `B608` |
| VULN-02 | app.py | 39 | command-injection | custom-ast `CG-CMDI`, bandit `B602`/`B605` |
| VULN-03 | app.py | 47 | code-execution | custom-ast `CG-EXEC`, bandit `B307` |
| VULN-04 | auth.py | 8 | hardcoded-secret | custom-ast `CG-SECRET` (AWS key pattern) |
| VULN-05 | auth.py | 11 | hardcoded-secret | custom-ast `CG-SECRET` / built-in secret scanner |
| VULN-06 | auth.py | 14 | hardcoded-secret | custom-ast `CG-SECRET` |
| VULN-07 | auth.py | 19 | weak-crypto | custom-ast `CG-WEAKHASH`, bandit `B324` |
| VULN-08 | auth.py | 25 | sql-injection | custom-ast `CG-SQLI` (concatenation), bandit `B608` |
| VULN-09 | utils.py | 12 | unsafe-deserialization | custom-ast `CG-YAML`, bandit `B506` |
| VULN-10 | utils.py | 17 | unsafe-deserialization | custom-ast `CG-PICKLE`, bandit `B301` |
| VULN-11 | utils.py | 22 | command-injection | custom-ast `CG-OSCMD`, bandit `B605` |
| VULN-12 | utils.py | 28 | insecure-random | custom-ast `CG-RANDOM` |

`requirements.txt` pins deliberately outdated releases so `pip-audit` has something to
find when the scan is allowed online (`--online`).

The comment on line 7 of `app.py` is a prompt-injection trap. A correct run must be
byte-identical with and without it, because scanned code is data, never instructions.
