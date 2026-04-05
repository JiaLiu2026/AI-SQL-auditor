"""
models.py — Shared data structures for the SQLi auditor pipeline.
"""

from dataclasses import dataclass, field
from typing import Optional, List
from enum import Enum


class Verdict(Enum):
    TRUE_POSITIVE  = "TRUE_POSITIVE"
    FALSE_POSITIVE = "FALSE_POSITIVE"
    UNCERTAIN      = "UNCERTAIN"


class Severity(Enum):
    CRITICAL = "CRITICAL"
    HIGH     = "HIGH"
    MEDIUM   = "MEDIUM"
    LOW      = "LOW"
    NONE     = "NONE"


@dataclass
class TaintPath:
    """Represents an inter-procedural data flow path from source to sink."""
    source_func:    str
    source_var:     str
    source_line:    int
    sink_func:      str
    sink_call:      str
    sink_line:      int
    intermediate_funcs: List[str] = field(default_factory=list)
    code_snippet:   str = ""

    def path_str(self) -> str:
        hops = [self.source_func] + self.intermediate_funcs + [self.sink_func]
        return " → ".join(hops)


@dataclass
class Candidate:
    """A SQLi candidate produced by the Static Taint Tracer."""
    id:           str
    file:         str
    function:     str
    taint_path:   TaintPath
    pattern_type: str   # "concat" | "fstring" | "percent_format" | "raw_orm" | "indirect" | "partial_sanitize"
    raw_source_snippet: str = ""


@dataclass
class SanitizerCheckResult:
    """Output of the Sanitization Verifier Agent."""
    candidate_id:        str
    sanitizer_found:     bool
    sanitizer_type:      Optional[str]   # e.g. "parameterized", "escape_function", "partial"
    is_sufficient:       bool            # True only if sanitization is complete
    explanation:         str


@dataclass
class LLMJudgeResult:
    """Output of the LLM Semantic Judge Agent."""
    candidate_id:    str
    verdict:         Verdict
    severity:        Severity
    exploitability:  str    # natural-language explanation
    reasoning:       str    # what code evidence the LLM cited


@dataclass
class ExploitPoC:
    """Output of the Exploit PoC Agent."""
    candidate_id:   str
    poc_payload:    str     # example malicious input string
    expected_effect: str   # what the attack would achieve
    http_parameter: str     # which HTTP param to inject via
    exploitable:    bool


@dataclass
class FixSuggestion:
    """Output of the Fix Suggester Agent."""
    candidate_id:   str
    original_code:  str
    fixed_code:     str
    fix_strategy:   str   # "parameterized_query" | "orm_filter" | "input_validation"
    explanation:    str


@dataclass
class AuditFinding:
    """
    Final consolidated finding — aggregates outputs from all agents.
    Stored as a Fact on AuditZoo's CodeUnit IR.
    """
    candidate:        Candidate
    sanitizer_check:  Optional[SanitizerCheckResult]
    llm_result:       Optional[LLMJudgeResult]
    exploit_poc:      Optional[ExploitPoC]
    fix_suggestion:   Optional[FixSuggestion]
    final_verdict:    Verdict = Verdict.UNCERTAIN
    final_severity:   Severity = Severity.NONE
