"""Verify engine: repository-grounded verification without an LLM.

Detects invented symbols and unprovable claims by comparing code against the
repository's own AST, the standard library and the project's declared
dependencies. Deterministic, offline, and fast enough to run on every edit.
"""

from backend.verifier.analyzer import SymbolVerifierAnalyzer
from backend.verifier.claim_verifier import (
    extract_test_paths,
    verify_run_claims,
    verify_test_execution,
    verify_test_file,
    verify_text_claims,
)
from backend.verifier.dependencies import parse_declared_dependencies
from backend.verifier.symbol_index import ModuleSymbols, SymbolIndex, parse_module_symbols
from backend.verifier.symbol_verifier import (
    CATEGORY,
    RULE_MISSING_ATTRIBUTE,
    RULE_MISSING_SYMBOL,
    RULE_UNKNOWN_MODULE,
    verify_repository,
    verify_source,
)

__all__ = [
    "CATEGORY",
    "ModuleSymbols",
    "RULE_MISSING_ATTRIBUTE",
    "RULE_MISSING_SYMBOL",
    "RULE_UNKNOWN_MODULE",
    "SymbolIndex",
    "SymbolVerifierAnalyzer",
    "extract_test_paths",
    "parse_declared_dependencies",
    "parse_module_symbols",
    "verify_repository",
    "verify_run_claims",
    "verify_source",
    "verify_test_execution",
    "verify_test_file",
    "verify_text_claims",
]
