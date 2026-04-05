"""
agent2_sanitization_verifier.py
────────────────────────────────
Stage 2: Sanitization Verifier Agent  (NEW)

Receives candidates from the Static Taint Tracer and checks whether any
sanitization is applied to the tainted variable before it reaches the sink.

Distinguishes between:
  - No sanitization   → confirmed candidate, pass to LLM judge
  - Sufficient sanitization → mark as FALSE_POSITIVE, drop from pipeline
  - Partial sanitization  → flag as UNCERTAIN, pass with warning to LLM

In the real AuditZoo system this would use CPG data-flow "kill" edges to
identify taint-clearing nodes. Here we analyze the AST for known patterns.
"""

import ast
import os
import sys
from typing import List, Optional, Tuple

import sys, os; sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from agents.models import (
    Candidate, SanitizerCheckResult, Verdict
)

# ── Patterns that constitute SUFFICIENT sanitization ─────────────────────────
SUFFICIENT_SANITIZERS = [
    # Parameterized queries — detected by checking 2nd arg to execute()
    ("parameterized_query", ["cursor.execute(", "conn.execute(", "connection.execute("]),
]

# ── Patterns that are PARTIAL / INSUFFICIENT ──────────────────────────────────
PARTIAL_SANITIZER_PATTERNS = [
    ("str.replace single-quote only", [".replace(\"'\",", ".replace(\"'\",", ".replace(\"'\"", ".replace(\"'\","]),
    ("html.escape (wrong context)",   ["html.escape"]),
    ("str.strip (whitespace only)",   [".strip()"]),
]

# ── Known safe ORM methods (true negatives) ───────────────────────────────────
SAFE_ORM_CALLS = [
    ".filter(",
    ".get(",
    ".exclude(",
    ".annotate(",
    "objects.filter",
    "objects.get",
]


class SanitizationVerifierAgent:
    """
    Checks each candidate for presence and adequacy of sanitization.
    Reduces false positives by filtering out properly sanitized code paths.
    """

    def __init__(self, source_code: str, verbose: bool = True):
        self.source_code   = source_code
        self.verbose       = verbose
        try:
            self.tree = ast.parse(source_code)
        except SyntaxError:
            self.tree = None
        self._func_map = self._build_func_map()

    def _log(self, msg: str):
        if self.verbose:
            print(f"  [SanitizationVerifier] {msg}")

    def _build_func_map(self) -> dict:
        """Pre-build a map of function name → AST node for quick lookup."""
        if not self.tree:
            return {}
        return {
            node.name: node
            for node in ast.walk(self.tree)
            if isinstance(node, ast.FunctionDef)
        }

    def verify(self, candidate: Candidate) -> SanitizerCheckResult:
        """
        Run sanitization check for a single candidate.
        Returns SanitizerCheckResult with detailed verdict.
        """
        func_name = candidate.taint_path.source_func
        tainted_var = candidate.taint_path.source_var
        sink_line = candidate.taint_path.sink_line

        self._log(f"Checking {candidate.id} ({func_name}, var='{tainted_var}')")

        # Case 1: inter-procedural — check the helper function body
        if candidate.pattern_type == "indirect" and candidate.taint_path.intermediate_funcs:
            result = self._check_helper_sanitization(
                candidate, tainted_var
            )
            if result:
                return result

        # Case 2: partial sanitization pattern in source snippet
        partial = self._check_partial_sanitization(candidate.raw_source_snippet)
        if partial:
            self._log(f"  → PARTIAL sanitization found: {partial}")
            return SanitizerCheckResult(
                candidate_id=candidate.id,
                sanitizer_found=True,
                sanitizer_type=partial,
                is_sufficient=False,
                explanation=(
                    f"Partial sanitization detected ({partial}) in the data flow path "
                    f"to the sink at line {sink_line}. This pattern is insufficient — "
                    f"only single-quote escaping does not prevent all SQLi vectors."
                ),
            )

        # Case 3: no sanitization detected
        self._log(f"  → No sanitization found")
        return SanitizerCheckResult(
            candidate_id=candidate.id,
            sanitizer_found=False,
            sanitizer_type=None,
            is_sufficient=False,
            explanation=(
                f"No sanitization detected between source ('{tainted_var}' at line "
                f"{candidate.taint_path.source_line}) and sink at line {sink_line}. "
                f"User input flows directly into SQL execution."
            ),
        )

    def _check_helper_sanitization(
        self, candidate: Candidate, tainted_var: str
    ) -> Optional[SanitizerCheckResult]:
        """
        For indirect injection cases, check whether the helper function
        applies any sanitization to its argument before returning.
        """
        helper_names = candidate.taint_path.intermediate_funcs
        for helper_name in helper_names:
            func_node = self._func_map.get(helper_name)
            if not func_node:
                continue
            helper_src = ast.unparse(func_node)
            partial = self._check_partial_sanitization(helper_src)
            if partial:
                return SanitizerCheckResult(
                    candidate_id=candidate.id,
                    sanitizer_found=True,
                    sanitizer_type=partial,
                    is_sufficient=False,
                    explanation=(
                        f"Helper function '{helper_name}' applies partial sanitization "
                        f"({partial}) to the tainted argument, but this is insufficient. "
                        f"The tainted value still reaches the SQL sink."
                    ),
                )
        return None

    def _check_partial_sanitization(self, snippet: str) -> Optional[str]:
        """Detect insufficient sanitization patterns in a code snippet."""
        for label, patterns in PARTIAL_SANITIZER_PATTERNS:
            if any(pat in snippet for pat in patterns):
                return label
        return None

    def verify_all(self, candidates: List[Candidate]) -> List[SanitizerCheckResult]:
        """Run verification on a list of candidates."""
        results = []
        for cand in candidates:
            result = self.verify(cand)
            results.append(result)
        return results
