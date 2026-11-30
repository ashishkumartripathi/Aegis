# Hallucination sample — ground truth

A module that parses, imports cleanly by eye, and was never executed. There is
**no security vulnerability** here: every expected finding belongs to the
`verify` pillar (`category = unverified_api_reference`).

## Real definitions (must never be flagged)

| Module | Real names |
| --- | --- |
| `database.py` | `Database`, `get_connection`, `DEFAULT_TIMEOUT_SECONDS`, `DATABASE_PATH` |
| `models.py` | `User`, `Session` (exported via `__all__`) |

## Expected verify findings

| # | Location | Rule | What is wrong |
| --- | --- | --- | --- |
| V1 | `service.py` `from database import ... UserAuthenticationManager ...` | `CG-SYMBOL` | No such class in `database.py`; closest real names are `Database` / `get_connection`. |
| V2 | `service.py` `from models import Account, ...` | `CG-SYMBOL` | `models.py` defines `User` and `Session` only. |
| V3 | `service.py` `database.close_pool()` | `CG-SYMBOLATTR` | Attribute does not exist on the local module `database`. |
| V4 | `service.py` `Account(**response.json())` | `CG-SYMBOL` (same line as V2's import) | The name is used after a failed import; the import line is the evidence root. |

## Valid imports that must stay clean

`os`, `sqlite3`, `pathlib.Path`, `requests` (declared in `requirements.txt`),
`database.Database`, `database.get_connection`, `models.Session`, `models.User`.

## Controls

`cache_path()` uses `Path` correctly and `sqlite_version()` uses `sqlite3`
correctly — neither may produce a finding.
