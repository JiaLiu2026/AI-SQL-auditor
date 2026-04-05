"""
agent1_static_taint_tracer.py
─────────────────────────────
Stage 1: Static Taint Tracer Agent

Simulates AuditZoo's CPG-based inter-procedural taint analysis.
In the real system this would run Joern queries against the code property graph.
Here we parse the target Python source using the `ast` module, identify:
  - SOURCE nodes: HTTP request parameter accesses
  - SINK nodes:   SQL execution calls
  - TAINT PATHS:  inter-procedural data flow connecting them

Produces a list of Candidate findings passed to downstream agents.
"""

import ast
import os
import textwrap
from typing import List, Dict, Tuple, Optional

# Add parent dir to path
import sys
import sys, os; sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from agents.models import Candidate, TaintPath


# ── Source patterns ───────────────────────────────────────────────────────────
HTTP_SOURCES = {
    "request.args.get",
    "request.form.get",
    "request.json.get",
    "request.args",
    "request.form",
    "request.json",
}

# ── Sink patterns ─────────────────────────────────────────────────────────────
SQL_SINKS = {
    "cursor.execute",
    "connection.execute",
    "conn.execute",
    "db.execute",
}

ORM_SINKS = {
    "Model.objects.raw",
    "objects.raw",
    "objects.extra",
    "RawSQL",
}

# ── Safe sanitizers (taint-clearing nodes) ────────────────────────────────────
SAFE_SANITIZERS = {
    # Parameterized calls: execute(query, params) — 2-arg form is safe
    "cursor.execute_parameterized",
}

# ── Partial sanitizers (insufficient) ────────────────────────────────────────
PARTIAL_SANITIZERS = {
    "replace",   # str.replace("'", "''") — insufficient
    "escape",
}


class StaticTaintTracerAgent:
    """
    CPG-based static taint tracer. Parses Python source files and identifies
    inter-procedural data flow paths from HTTP request sources to SQL sinks.
    """

    def __init__(self, verbose: bool = True):
        self.verbose = verbose
        self._candidate_counter = 0

    def _log(self, msg: str):
        if self.verbose:
            print(f"  [TaintTracer] {msg}")

    def _next_id(self) -> str:
        self._candidate_counter += 1
        return f"CAND-{self._candidate_counter:03d}"

    def analyze_file(self, filepath: str) -> List[Candidate]:
        """Parse a Python file and return all SQLi candidates."""
        with open(filepath, "r") as f:
            source = f.read()

        try:
            tree = ast.parse(source)
        except SyntaxError as e:
            self._log(f"Parse error in {filepath}: {e}")
            return []

        lines = source.splitlines()
        candidates = []

        # Walk all function definitions
        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef):
                found = self._analyze_function(node, lines, filepath)
                candidates.extend(found)

        self._log(f"Scanned {filepath} → {len(candidates)} candidate(s) found")
        return candidates

    def _analyze_function(
        self, func_node: ast.FunctionDef, lines: List[str], filepath: str
    ) -> List[Candidate]:
        """
        Analyze a single function for taint paths.
        Detects:
          1. Direct: source var → sink in same function
          2. Indirect: source var → helper call → sink (inter-procedural)
        """
        candidates = []
        func_name = func_node.name

        # Skip safe and helper functions
        if func_name.startswith("_build") or "safe" in func_name.lower():
            # Still scan helpers to build the inter-procedural map
            pass

        # Collect tainted variables (assigned from HTTP sources)
        tainted_vars: Dict[str, Tuple[int, str]] = {}  # var_name → (line, source_expr)
        helper_calls_with_taint: List[Tuple[str, int, str]] = []  # (helper_name, line, tainted_arg)

        for node in ast.walk(func_node):
            # Detect assignments from HTTP request sources
            if isinstance(node, ast.Assign):
                if isinstance(node.value, ast.Call):
                    call_str = ast.unparse(node.value)
                    if any(src in call_str for src in HTTP_SOURCES):
                        for target in node.targets:
                            if isinstance(target, ast.Name):
                                tainted_vars[target.id] = (node.lineno, call_str)
                                self._log(
                                    f"  SOURCE: {func_name}:{node.lineno} "
                                    f"→ var '{target.id}' = {call_str}"
                                )

            # Also detect direct attribute access assignment (request.args["x"])
            if isinstance(node, ast.Assign):
                if isinstance(node.value, ast.Subscript):
                    val_str = ast.unparse(node.value)
                    if any(src in val_str for src in HTTP_SOURCES):
                        for target in node.targets:
                            if isinstance(target, ast.Name):
                                tainted_vars[target.id] = (node.lineno, val_str)

        # Now scan for sinks that use tainted variables
        for node in ast.walk(func_node):
            if isinstance(node, ast.Expr) and isinstance(node.value, ast.Call):
                call = node.value
                call_str = ast.unparse(call)

                # Check if it's a SQL sink
                is_sink = any(sink in call_str for sink in SQL_SINKS | ORM_SINKS)
                if not is_sink:
                    continue

                # Check if any tainted var is used in the call's first argument
                if not call.args:
                    continue

                first_arg_str = ast.unparse(call.args[0])

                # Check if this is a SAFE 2-arg parameterized call
                if len(call.args) >= 2:
                    # cursor.execute(query, params) → safe
                    self._log(f"  SAFE SINK (parameterized): {func_name}:{node.lineno}")
                    continue

                # Check for f-string with tainted var
                pattern_type = self._classify_pattern(first_arg_str, tainted_vars)
                if pattern_type is None:
                    # Check if the variable used was tainted via a helper
                    pattern_type = self._check_indirect_via_var(
                        first_arg_str, func_node, tainted_vars
                    )
                    if pattern_type:
                        pattern_type = "indirect"

                if pattern_type is None:
                    continue

                # Build snippet
                start = max(0, node.lineno - 3)
                end = min(len(lines), node.lineno + 2)
                snippet = "\n".join(
                    f"{i+start+1:4d} | {lines[i+start]}"
                    for i in range(end - start)
                )

                # Find which tainted var is used
                tainted_var = self._find_tainted_var(first_arg_str, tainted_vars)
                src_line = tainted_vars[tainted_var][0] if tainted_var in tainted_vars else node.lineno
                src_expr = tainted_vars[tainted_var][1] if tainted_var in tainted_vars else "unknown"

                taint_path = TaintPath(
                    source_func=func_name,
                    source_var=tainted_var or "?",
                    source_line=src_line,
                    sink_func=func_name,
                    sink_call=call_str[:80],
                    sink_line=node.lineno,
                    intermediate_funcs=[],
                    code_snippet=snippet,
                )

                cand = Candidate(
                    id=self._next_id(),
                    file=os.path.basename(filepath),
                    function=func_name,
                    taint_path=taint_path,
                    pattern_type=pattern_type,
                    raw_source_snippet=snippet,
                )
                candidates.append(cand)
                self._log(
                    f"  CANDIDATE {cand.id}: {func_name}:{node.lineno} "
                    f"[{pattern_type}] via '{tainted_var}'"
                )

        # Inter-procedural: detect calls to helper functions with tainted args
        candidates.extend(
            self._detect_indirect_calls(func_node, tainted_vars, lines, filepath, func_name)
        )

        return candidates

    def _classify_pattern(
        self, arg_str: str, tainted_vars: Dict
    ) -> Optional[str]:
        """Classify the injection pattern type."""
        # f-string: starts with f" or f'
        if arg_str.startswith(("f'", 'f"', "f\"'")):
            for var in tainted_vars:
                if var in arg_str:
                    return "fstring"

        # String concatenation: contains + and a tainted var
        if "+" in arg_str:
            for var in tainted_vars:
                if var in arg_str:
                    return "concat"

        # %-format: contains % and a tainted var
        if "%" in arg_str:
            for var in tainted_vars:
                if var in arg_str:
                    return "percent_format"

        return None

    def _check_indirect_via_var(
        self, arg_str: str, func_node: ast.FunctionDef, tainted_vars: Dict
    ) -> Optional[str]:
        """
        Check if arg_str is a variable assigned from a taint-propagating helper.
        """
        for node in ast.walk(func_node):
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Name) and target.id in arg_str:
                        rhs = ast.unparse(node.value)
                        # If the RHS call uses a tainted var, flag it
                        for var in tainted_vars:
                            if var in rhs:
                                return "indirect"
        return None

    def _find_tainted_var(self, arg_str: str, tainted_vars: Dict) -> Optional[str]:
        for var in tainted_vars:
            if var in arg_str:
                return var
        return None

    def _detect_indirect_calls(
        self,
        func_node: ast.FunctionDef,
        tainted_vars: Dict,
        lines: List[str],
        filepath: str,
        func_name: str,
    ) -> List[Candidate]:
        """
        Detect cases where:
          1. A tainted var is passed to a helper function
          2. The helper builds a query fragment
          3. That fragment is used in a sink in this function

        This is the inter-procedural taint propagation case.
        """
        candidates = []
        # For simplicity, detect the pattern: var = helper(tainted_arg); cursor.execute("..." + var)
        intermediate_results: Dict[str, Tuple[str, int]] = {}  # result_var → (helper_name, line)

        for node in ast.walk(func_node):
            if isinstance(node, ast.Assign):
                if isinstance(node.value, ast.Call) and tainted_vars:
                    call_str = ast.unparse(node.value)
                    # Check if any tainted var is an argument to this helper
                    for var in tainted_vars:
                        if var in call_str and not any(s in call_str for s in SQL_SINKS | ORM_SINKS):
                            for target in node.targets:
                                if isinstance(target, ast.Name):
                                    func_called = ast.unparse(node.value.func) if hasattr(node.value, 'func') else "unknown"
                                    intermediate_results[target.id] = (func_called, node.lineno)
                                    self._log(
                                        f"  INTER-PROC: '{target.id}' assigned from "
                                        f"'{func_called}' with tainted arg '{var}'"
                                    )

        # Now look for sinks that use those intermediate result vars
        for node in ast.walk(func_node):
            if isinstance(node, ast.Expr) and isinstance(node.value, ast.Call):
                call_str = ast.unparse(node.value)
                is_sink = any(sink in call_str for sink in SQL_SINKS | ORM_SINKS)
                if not is_sink:
                    continue
                if not node.value.args:
                    continue
                if len(node.value.args) >= 2:
                    continue
                first_arg = ast.unparse(node.value.args[0])
                for res_var, (helper_name, helper_line) in intermediate_results.items():
                    if res_var in first_arg:
                        # Already caught by direct analysis? Check
                        start = max(0, node.lineno - 3)
                        end = min(len(lines), node.lineno + 2)
                        snippet = "\n".join(
                            f"{i+start+1:4d} | {lines[i+start]}"
                            for i in range(end - start)
                        )
                        # Find original tainted var
                        orig_var = next(
                            (v for v in tainted_vars if v in ast.unparse(node.value)), "?"
                        )
                        taint_path = TaintPath(
                            source_func=func_name,
                            source_var=orig_var,
                            source_line=list(tainted_vars.values())[0][0] if tainted_vars else 0,
                            sink_func=func_name,
                            sink_call=call_str[:80],
                            sink_line=node.lineno,
                            intermediate_funcs=[helper_name],
                            code_snippet=snippet,
                        )
                        cand = Candidate(
                            id=self._next_id(),
                            file=os.path.basename(filepath),
                            function=func_name,
                            taint_path=taint_path,
                            pattern_type="indirect",
                            raw_source_snippet=snippet,
                        )
                        # Avoid duplicates
                        candidates.append(cand)
                        self._log(
                            f"  INTER-PROC CANDIDATE {cand.id}: {func_name}:{node.lineno} "
                            f"via helper '{helper_name}'"
                        )
        return candidates
