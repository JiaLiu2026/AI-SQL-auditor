"""
pipeline.py
───────────
4-Agent SQLi Auditor Pipeline

  Agent 1 — Static Taint Tracer       →  Candidates
  Agent 2 — Sanitization Verifier     →  SanitizerCheckResults
  Agent 3 — LLM Semantic Judge        →  LLMJudgeResults  (live API or fallback)
  Agent 4 — Exploit PoC Generator     →  ExploitPoCs
  ──────────────────────────────────────────────────────
  Output  → List[AuditFinding]  (printed + returned)

AuditZoo integration note:
  In the full system, each agent subclasses BaseAnalysisAgent and stores
  results as Facts on CodeUnit IR nodes via the Request/Response protocol.
  The pipeline is invoked with auto_detect_backend(repo_path) followed
  by AnalysisRuntime context initialization.

Usage:
  python pipeline.py --target target_apps/target_app.py
  python pipeline.py --target /path/to/your_app.py --verbose
"""

import os
import sys
import argparse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from agents.models                      import AuditFinding, Verdict, Severity
from agents.agent1_static_taint_tracer  import StaticTaintTracerAgent
from agents.agent2_sanitization_verifier import SanitizationVerifierAgent
from agents.agent3_llm_semantic_judge   import LLMSemanticJudgeAgent
from agents.agent4_exploit_poc          import ExploitPoCAgent


class SQLiAuditPipeline:
    """
    Orchestrates the 4-agent SQLi auditing pipeline against a Python source file.
    """

    def __init__(self, verbose: bool = True, model: str = "claude-sonnet-4-6"):
        self.verbose = verbose
        self.model   = model

    def _section(self, title: str):
        if self.verbose:
            print(f"\n{'─' * 60}\n  {title}\n{'─' * 60}")

    def run(self, target_file: str) -> list:
        """
        Run the full pipeline against target_file.
        Returns a list of AuditFinding objects.
        """
        if not os.path.exists(target_file):
            print(f"ERROR: file not found: {target_file}")
            sys.exit(1)

        with open(target_file) as f:
            source_code = f.read()

        # ── Agent 1: Static Taint Tracer ──────────────────────────────────
        self._section("AGENT 1 — Static Taint Tracer")
        tracer     = StaticTaintTracerAgent(verbose=self.verbose)
        candidates = tracer.analyze_file(target_file)
        if self.verbose:
            print(f"  → {len(candidates)} candidate(s) identified")

        if not candidates:
            print("  No SQLi candidates found.")
            return []

        # ── Agent 2: Sanitization Verifier ────────────────────────────────
        self._section("AGENT 2 — Sanitization Verifier")
        verifier = SanitizationVerifierAgent(source_code, verbose=self.verbose)
        san_list = verifier.verify_all(candidates)
        san_map  = {r.candidate_id: r for r in san_list}

        # ── Agent 3: LLM Semantic Judge ───────────────────────────────────
        self._section("AGENT 3 — LLM Semantic Judge")
        judge    = LLMSemanticJudgeAgent(verbose=self.verbose, model=self.model)
        llm_list = judge.judge_all(candidates, san_map)
        llm_map  = {r.candidate_id: r for r in llm_list}

        # ── Agent 4: Exploit PoC Generator ───────────────────────────────
        self._section("AGENT 4 — Exploit PoC Generator")
        poc_agent = ExploitPoCAgent(verbose=self.verbose)
        poc_map   = poc_agent.generate_all(candidates, llm_map)

        # ── Consolidate findings ──────────────────────────────────────────
        findings = []
        for cand in candidates:
            llm = llm_map.get(cand.id)
            findings.append(AuditFinding(
                candidate       = cand,
                sanitizer_check = san_map.get(cand.id),
                llm_result      = llm,
                exploit_poc     = poc_map.get(cand.id),
                fix_suggestion  = None,
                final_verdict   = llm.verdict  if llm else Verdict.UNCERTAIN,
                final_severity  = llm.severity if llm else Severity.NONE,
            ))

        return findings

    def print_findings(self, findings: list):
        """Pretty-print all confirmed TRUE_POSITIVE findings."""
        confirmed = [f for f in findings if f.final_verdict == Verdict.TRUE_POSITIVE]
        print(f"\n{'═'*60}")
        print(f"  AUDIT COMPLETE — {len(confirmed)} confirmed vulnerability(ies)")
        print(f"{'═'*60}")

        for finding in confirmed:
            cand = finding.candidate
            llm  = finding.llm_result
            poc  = finding.exploit_poc
            print(f"\n  [{finding.final_severity.value}] {cand.id} | {cand.function}")
            print(f"  Pattern:  {cand.pattern_type}")
            print(f"  Source:   '{cand.taint_path.source_var}' at line {cand.taint_path.source_line}")
            print(f"  Sink:     line {cand.taint_path.sink_line}")
            if llm:
                print(f"  Verdict:  {llm.verdict.value}")
                print(f"  Reason:   {llm.reasoning}")
            if poc and poc.exploitable:
                print(f"  PoC:      {poc.poc_payload}  (param: {poc.http_parameter})")
                print(f"  Effect:   {poc.expected_effect.splitlines()[0]}")
            print()

        false_positives = [f for f in findings if f.final_verdict == Verdict.FALSE_POSITIVE]
        uncertain       = [f for f in findings if f.final_verdict == Verdict.UNCERTAIN]
        if false_positives:
            print(f"  False positives filtered: {len(false_positives)}")
        if uncertain:
            print(f"  Uncertain (manual review needed): {len(uncertain)}")


def main():
    parser = argparse.ArgumentParser(
        description="AI-Powered SQL Injection Auditor — 4-Agent Pipeline"
    )
    parser.add_argument(
        "--target",
        default=os.path.join(os.path.dirname(__file__), "target_apps", "target_app.py"),
        help="Python file to audit",
    )
    parser.add_argument(
        "--verbose", action="store_true", default=True,
        help="Show per-agent output",
    )
    parser.add_argument(
        "--model", default="claude-sonnet-4-6",
        help="Anthropic model name (used when ANTHROPIC_API_KEY is set)",
    )
    args = parser.parse_args()

    print("\n" + "█"*60)
    print("  AI-Powered SQL Injection Auditor")
    print("  Liu & Calvetti · COMS 4995 · Columbia University")
    print("█"*60)
    print(f"\n  Target: {args.target}")

    pipeline = SQLiAuditPipeline(verbose=args.verbose, model=args.model)
    findings = pipeline.run(args.target)
    pipeline.print_findings(findings)


if __name__ == "__main__":
    main()
