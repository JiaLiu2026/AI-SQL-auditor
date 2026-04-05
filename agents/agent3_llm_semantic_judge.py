"""
agent3_llm_semantic_judge.py
─────────────────────────────
Stage 3: LLM Semantic Judge Agent

Receives candidates (with sanitization check results) from Agent 2 and
performs evidence-anchored semantic assessment via the Anthropic Claude API.

Key design principle (from proposal §V.C):
  The LLM does NOT discover bugs — it acts as a semantic judge reasoning
  ONLY about the static evidence already established by Agents 1 and 2.
  This eliminates hallucination: the LLM cannot flag safe calls it "guesses"
  are vulnerable because it only receives confirmed taint-path evidence.

Usage:
  Set ANTHROPIC_API_KEY in your environment before running.
  Falls back to deterministic rule-based mode if key is not set.
"""

import os
import sys
import json
import re
from typing import Optional

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from agents.models import (
    Candidate, SanitizerCheckResult, LLMJudgeResult,
    Verdict, Severity
)

# ── Severity mapping by pattern type ─────────────────────────────────────────
PATTERN_SEVERITY = {
    "concat":           Severity.CRITICAL,
    "fstring":          Severity.CRITICAL,
    "percent_format":   Severity.HIGH,
    "raw_orm":          Severity.HIGH,
    "indirect":         Severity.HIGH,
    "partial_sanitize": Severity.MEDIUM,
}

# ── System prompt ─────────────────────────────────────────────────────────────
SYSTEM_PROMPT = """You are a security analysis judge for SQL injection vulnerabilities.

You will receive structured static analysis evidence about a potential SQL injection
vulnerability in Python code. Your job is to judge this evidence — NOT to discover
new vulnerabilities or reason freely about code you have not seen.

Respond with a JSON object containing exactly these fields:
{
  "verdict": "TRUE_POSITIVE" | "FALSE_POSITIVE" | "UNCERTAIN",
  "severity": "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "NONE",
  "reasoning": "<one paragraph citing specific lines and evidence provided>",
  "exploitability": "<one paragraph describing the attack surface and impact>"
}

Rules:
- Base your verdict ONLY on the evidence provided. Do not speculate.
- If sufficient sanitization is confirmed → FALSE_POSITIVE.
- If partial sanitization is present → TRUE_POSITIVE with reduced severity.
- If no sanitization and a taint path is confirmed → TRUE_POSITIVE.
- CRITICAL: direct string concat or f-string with no mitigation.
- HIGH: %-format operator or ORM raw() with no mitigation.
- MEDIUM: any pattern with partial sanitization present.
- Reasoning must cite the specific source line, sink line, and pattern type.
- Respond with valid JSON only. No markdown fences, no text outside the JSON."""


def _build_prompt(candidate: Candidate,
                  sanitizer_result: Optional[SanitizerCheckResult]) -> str:
    """Build the structured evidence prompt sent to the LLM."""
    if sanitizer_result:
        san_section = f"""
SANITIZATION CHECK RESULT (from Agent 2):
  sanitizer_found:  {sanitizer_result.sanitizer_found}
  sanitizer_type:   {sanitizer_result.sanitizer_type or 'None'}
  is_sufficient:    {sanitizer_result.is_sufficient}
  explanation:      {sanitizer_result.explanation}"""
    else:
        san_section = "\nSANITIZATION CHECK RESULT: Not available (assume no sanitization)."

    return f"""STATIC TAINT ANALYSIS EVIDENCE (from Agent 1):

  Candidate ID:     {candidate.id}
  Function:         {candidate.function}
  File:             {candidate.file}
  Pattern type:     {candidate.pattern_type}

  Taint path:
    Source variable: '{candidate.taint_path.source_var}'
    Source line:     {candidate.taint_path.source_line}
    Source expr:     HTTP request parameter access
    Sink call:       {candidate.taint_path.sink_call}
    Sink line:       {candidate.taint_path.sink_line}
    Intermediate:    {candidate.taint_path.intermediate_funcs or 'None (direct path)'}

  Code snippet:
{candidate.raw_source_snippet}
{san_section}

Based on this evidence, provide your verdict as a JSON object."""


def _parse_llm_response(text: str) -> dict:
    """Parse and validate JSON response from the LLM."""
    text = text.strip()
    # Strip markdown fences if present
    if text.startswith("```"):
        lines = text.split("\n")
        text = "\n".join(lines[1:-1] if lines[-1].strip() == "```" else lines[1:])

    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        match = re.search(r'\{.*\}', text, re.DOTALL)
        if match:
            data = json.loads(match.group())
        else:
            raise ValueError(f"Cannot parse LLM response as JSON: {text[:200]}")

    verdict_map = {
        "TRUE_POSITIVE":  Verdict.TRUE_POSITIVE,
        "FALSE_POSITIVE": Verdict.FALSE_POSITIVE,
        "UNCERTAIN":      Verdict.UNCERTAIN,
    }
    severity_map = {
        "CRITICAL": Severity.CRITICAL,
        "HIGH":     Severity.HIGH,
        "MEDIUM":   Severity.MEDIUM,
        "LOW":      Severity.LOW,
        "NONE":     Severity.NONE,
    }

    v = data.get("verdict", "").upper().strip()
    s = data.get("severity", "").upper().strip()

    if v not in verdict_map:
        raise ValueError(f"Unknown verdict: {v}")
    if s not in severity_map:
        raise ValueError(f"Unknown severity: {s}")

    return {
        "verdict":        verdict_map[v],
        "severity":       severity_map[s],
        "reasoning":      data.get("reasoning", ""),
        "exploitability": data.get("exploitability", ""),
    }


def _rule_based_verdict(candidate: Candidate,
                        sanitizer_result: Optional[SanitizerCheckResult]) -> dict:
    """
    Deterministic fallback (offline / CI mode, or when API key not set).
    Implements exactly the verdict logic from Listing 3 of the proposal.
    """
    pattern = candidate.pattern_type
    tp = candidate.taint_path

    # Sufficient sanitization → FALSE_POSITIVE (no LLM cost)
    if sanitizer_result and sanitizer_result.sanitizer_found and sanitizer_result.is_sufficient:
        return {
            "verdict":        Verdict.FALSE_POSITIVE,
            "severity":       Severity.NONE,
            "reasoning":      (
                f"Sanitization ({sanitizer_result.sanitizer_type}) clears "
                f"taint before sink at line {tp.sink_line}."
            ),
            "exploitability": "Not exploitable — sufficient sanitization detected.",
        }

    # Partial sanitization → TRUE_POSITIVE, downgraded severity
    if sanitizer_result and sanitizer_result.sanitizer_found and not sanitizer_result.is_sufficient:
        base = PATTERN_SEVERITY.get(pattern, Severity.MEDIUM)
        downgrade = {
            Severity.CRITICAL: Severity.HIGH,
            Severity.HIGH:     Severity.MEDIUM,
            Severity.MEDIUM:   Severity.LOW,
            Severity.LOW:      Severity.LOW,
        }
        return {
            "verdict":        Verdict.TRUE_POSITIVE,
            "severity":       downgrade.get(base, base),
            "reasoning":      (
                f"Partial sanitization ({sanitizer_result.sanitizer_type}) is insufficient. "
                f"'{tp.source_var}' still reaches sink at line {tp.sink_line}."
            ),
            "exploitability": (
                "Partial mitigation present but insufficient — numeric injection "
                "and UNION-based attacks bypass single-quote escaping."
            ),
        }

    # No sanitization — pattern-specific evidence-anchored reasoning
    REASONING = {
        "fstring": (
            f"'{tp.source_var}' embedded in f-string at line {tp.sink_line}. "
            f"F-strings provide no SQL escaping. TRUE_POSITIVE."
        ),
        "percent_format": (
            f"'{tp.source_var}' interpolated via % operator at line {tp.sink_line}. "
            f"NOT equivalent to parameterized queries. TRUE_POSITIVE."
        ),
        "concat": (
            f"'{tp.source_var}' concatenated (+) into SQL at line {tp.sink_line}. "
            f"No escaping present. TRUE_POSITIVE."
        ),
        "raw_orm": (
            f"'{tp.source_var}' flows into raw() f-string at line {tp.sink_line}. "
            f"ORM raw() bypasses query builder. TRUE_POSITIVE."
        ),
        "indirect": (
            f"'{tp.source_var}' (line {tp.source_line}) passes through "
            f"{tp.intermediate_funcs}, reaching sink at line {tp.sink_line}. "
            f"Inter-procedural taint confirmed. TRUE_POSITIVE."
        ),
    }
    EXPLOIT = {
        "concat":         "Payload `1 OR 1=1--` bypasses WHERE. `1; DROP TABLE users--` is destructive.",
        "fstring":        "Payload `' OR '1'='1` returns all rows. `'; DROP TABLE products;--` drops table.",
        "percent_format": "Payload `1 UNION SELECT username, password FROM users--` exfiltrates credentials.",
        "raw_orm":        "Payload `admin'--` logs in without password. UNION attacks enumerate schema.",
        "indirect":       "Taint crosses function boundary; equally exploitable as direct injection.",
    }

    return {
        "verdict":        Verdict.TRUE_POSITIVE,
        "severity":       PATTERN_SEVERITY.get(pattern, Severity.MEDIUM),
        "reasoning":      REASONING.get(
            pattern,
            f"'{tp.source_var}' reaches SQL sink at line {tp.sink_line} without sanitization."
        ),
        "exploitability": EXPLOIT.get(
            pattern,
            "User-controlled input reaches a SQL execution call without sanitization."
        ),
    }


# ── Main agent class ──────────────────────────────────────────────────────────
class LLMSemanticJudgeAgent:
    """
    Evidence-anchored LLM Semantic Judge.

    Uses Anthropic Claude API when ANTHROPIC_API_KEY is set in the environment.
    Automatically falls back to deterministic rule-based mode if the key is
    absent or the anthropic package is not installed.

    The LLM receives ONLY the static evidence from Agents 1 and 2 — it cannot
    hallucinate about code outside the provided evidence window.
    """

    def __init__(self, verbose: bool = True, model: str = "claude-sonnet-4-6"):
        self.verbose = verbose
        self.model   = model
        self._client = None
        self._api_available = False

        api_key = os.environ.get("ANTHROPIC_API_KEY", "").strip()
        if api_key:
            try:
                import anthropic
                self._client = anthropic.Anthropic(api_key=api_key)
                self._api_available = True
                self._log(f"Anthropic API ready — model: {self.model}")
            except ImportError:
                self._log(
                    "WARNING: 'anthropic' package not installed. "
                    "Run: pip install anthropic\n"
                    "  → Falling back to deterministic rule-based mode."
                )
        else:
            self._log(
                "ANTHROPIC_API_KEY not set — using deterministic fallback mode.\n"
                "  → To enable live LLM judging: export ANTHROPIC_API_KEY=sk-ant-..."
            )

    def _log(self, msg: str):
        if self.verbose:
            print(f"  [LLMJudge] {msg}")

    def judge(
        self,
        candidate: Candidate,
        sanitizer_result: Optional[SanitizerCheckResult],
    ) -> LLMJudgeResult:
        """
        Assess a single candidate.
        Routes to live API or deterministic fallback based on availability.
        """
        self._log(f"Judging {candidate.id} [{candidate.pattern_type}]")

        if self._api_available:
            result = self._judge_via_api(candidate, sanitizer_result)
        else:
            result = _rule_based_verdict(candidate, sanitizer_result)

        self._log(
            f"  → Verdict: {result['verdict'].value}, "
            f"Severity: {result['severity'].value}"
        )

        return LLMJudgeResult(
            candidate_id  = candidate.id,
            verdict       = result["verdict"],
            severity      = result["severity"],
            reasoning     = result["reasoning"],
            exploitability= result["exploitability"],
        )

    def _judge_via_api(
        self,
        candidate: Candidate,
        sanitizer_result: Optional[SanitizerCheckResult],
    ) -> dict:
        """Send evidence to Anthropic Claude and parse the JSON response."""
        prompt = _build_prompt(candidate, sanitizer_result)

        try:
            response = self._client.messages.create(
                model      = self.model,
                max_tokens = 1024,
                system     = SYSTEM_PROMPT,
                messages   = [{"role": "user", "content": prompt}],
            )
            text = response.content[0].text
            self._log(f"  API response: {len(text)} chars")
            return _parse_llm_response(text)

        except Exception as e:
            self._log(f"  API error: {e} — falling back to rule-based mode")
            return _rule_based_verdict(candidate, sanitizer_result)

    def judge_all(
        self,
        candidates: list,
        sanitizer_results: dict,   # candidate_id → SanitizerCheckResult
    ) -> list:
        """Run judge() on every candidate. Returns list[LLMJudgeResult]."""
        return [self.judge(c, sanitizer_results.get(c.id)) for c in candidates]
