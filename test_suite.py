"""
test_suite.py
─────────────
3-Method Evaluation Suite for the SQLi Auditor Pipeline.
Matches exactly the evaluation described in the proposal (Table II & III).

Methods compared:
  1. Static-Only  — Agent 1 alone
  2. LLM-Only     — Simulated LLM with no static grounding (baseline)
  3. Hybrid       — Full 4-agent pipeline (Agents 1–4)

Ground truth:
  TP-01  ..concat              → VULN
  TP-02  ..fstring             → VULN
  TP-03  ..pct_format          → VULN
  TP-04  ..raw_orm             → VULN
  TP-05  ..partial_sanitize    → VULN  (partial sanitization — insufficient)
  TP-06  ..concat_multi        → VULN  (multi-source concat)
  TP-07  ..str_format          → VULN  (str.format() method)
  TP-08  ..concat_var          → VULN  (multi-step concat via intermediate var)
  TN-01  ..positional          → SAFE
  TN-02  ..named               → SAFE
  TN-03  ..orm_filter          → SAFE
  TN-04  ..psycopg2            → SAFE
  TN-05  ..constant_sql        → SAFE  (no user input)
  TN-06  ..sqlalchemy_named    → SAFE  (named bind params)
  TN-07  ..psycopg2_composition→ SAFE  (sql.SQL composition with bind tuple)
  TN-08  ..dict_bind           → SAFE  (dict-style :uid/:act named bind)
  HARD-01 ..param_only         → VULN  (function-parameter source, beyond lexicon)
  HARD-02 ..session_source     → VULN  (session.get not in HTTP_SOURCES)
  HARD-03 ..int_coercion       → SAFE  (int() type guarantee not in sanitizer list)

Usage:
  python test_suite.py
  python test_suite.py --output results/evaluation_results.json
"""

import sys
import os
import json
import argparse
from typing import Dict, List, Tuple

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from agents.models import Verdict, Severity
from agents.agent1_static_taint_tracer import StaticTaintTracerAgent
from agents.agent2_sanitization_verifier import SanitizationVerifierAgent
from agents.agent3_llm_semantic_judge import LLMSemanticJudgeAgent
from agents.agent4_exploit_poc import ExploitPoCAgent

# ── Ground truth ──────────────────────────────────────────────────────────────
GROUND_TRUTH: Dict[str, str] = {
    "get_user_by_id_concat":            "VULN",   # TP-01
    "search_products_fstring":          "VULN",   # TP-02
    "get_order_percent_format":         "VULN",   # TP-03
    "get_profile_raw_orm":              "VULN",   # TP-04
    "search_users_partial_sanitize":    "VULN",   # TP-05  partial sanitization
    "lookup_account_concat_multi":      "VULN",   # TP-06  multi-source concat
    "update_user_str_format":           "VULN",   # TP-07  str.format() method
    "get_user_email_concat_var":        "VULN",   # TP-08  multi-step concat via var
    "get_user_safe_positional":         "SAFE",   # TN-01
    "search_products_safe_named":       "SAFE",   # TN-02
    "get_orders_safe_orm_filter":       "SAFE",   # TN-03
    "get_reports_safe_psycopg2":        "SAFE",   # TN-04
    "get_active_user_count":            "SAFE",   # TN-05  constant SQL
    "get_subscription_safe_sqlalchemy": "SAFE",   # TN-06  SQLAlchemy named bind
    "search_safe_psycopg2_composition": "SAFE",   # TN-07  sql.SQL composition
    "audit_log_safe_dict_bind":         "SAFE",   # TN-08  dict-style :uid/:act bind
    "process_user_query":               "VULN",   # HARD-01 fn-param source
    "search_via_session":               "VULN",   # HARD-02 session source
    "search_with_int_coercion":         "SAFE",   # HARD-03 int() type guarantee
}

SCENARIO_IDS = {
    "get_user_by_id_concat":            "TP-01",
    "search_products_fstring":          "TP-02",
    "get_order_percent_format":         "TP-03",
    "get_profile_raw_orm":              "TP-04",
    "search_users_partial_sanitize":    "TP-05",
    "lookup_account_concat_multi":      "TP-06",
    "update_user_str_format":           "TP-07",
    "get_user_email_concat_var":        "TP-08",
    "get_user_safe_positional":         "TN-01",
    "search_products_safe_named":       "TN-02",
    "get_orders_safe_orm_filter":       "TN-03",
    "get_reports_safe_psycopg2":        "TN-04",
    "get_active_user_count":            "TN-05",
    "get_subscription_safe_sqlalchemy": "TN-06",
    "search_safe_psycopg2_composition": "TN-07",
    "audit_log_safe_dict_bind":         "TN-08",
    "process_user_query":               "HARD-01",
    "search_via_session":               "HARD-02",
    "search_with_int_coercion":         "HARD-03",
}

# ── LLM-Only baseline (simulates hallucination failures) ─────────────────────
# Mirrors the documented failure modes from Steenhoek et al. [2024]:
#   FP on TN-01: ? placeholder confused as vulnerable
#   FP on TN-04: %s+params token confused as vulnerable
#   FN on TP-03: % format operator confused as safe
LLM_ONLY_VERDICTS: Dict[str, str] = {
    "get_user_by_id_concat":            "VULN",   # TP — correct
    "search_products_fstring":          "VULN",   # TP — correct
    "get_order_percent_format":         "SAFE",   # FN — misses % format (confused with psycopg2)
    "get_profile_raw_orm":              "VULN",   # TP — correct
    "search_users_partial_sanitize":    "SAFE",   # FN — LLM trusts .replace() as sanitization
    "lookup_account_concat_multi":      "VULN",   # TP — correct (obvious + concat)
    "update_user_str_format":           "VULN",   # TP — recognizes .format() interpolation with user input
    "get_user_email_concat_var":        "VULN",   # TP — recognizes multi-step concat
    "get_user_safe_positional":         "VULN",   # FP — flags ? placeholder as dangerous
    "search_products_safe_named":       "SAFE",   # TN — correct
    "get_orders_safe_orm_filter":       "SAFE",   # TN — correct
    "get_reports_safe_psycopg2":        "VULN",   # FP — %s token confused with TP-03
    "get_active_user_count":            "SAFE",   # TN — correct (no user input)
    "get_subscription_safe_sqlalchemy": "VULN",   # FP — :user_id token confused with interpolation
    "search_safe_psycopg2_composition": "VULN",   # FP — sees ? near user var, Steenhoek-style miss
    "audit_log_safe_dict_bind":         "VULN",   # FP — :uid/:act named bind confused with interpolation
    "process_user_query":               "VULN",   # TP — defensive single-fn analysis catches f-string
    "search_via_session":               "VULN",   # TP — recognizes session as user-influenced
    "search_with_int_coercion":         "SAFE",   # TN — recognizes int() type guarantee
}


def compute_metrics(
    verdicts: Dict[str, str], ground_truth: Dict[str, str]
) -> Dict:
    """Compute precision, recall, F1, accuracy from verdict and GT dicts."""
    tp = tn = fp = fn = 0
    per_scenario = {}

    for func, gt in ground_truth.items():
        pred = verdicts.get(func, "SAFE")
        gt_vuln   = gt   == "VULN"
        pred_vuln = pred == "VULN"

        if gt_vuln and pred_vuln:
            result = "TP"; tp += 1
        elif not gt_vuln and not pred_vuln:
            result = "TN"; tn += 1
        elif not gt_vuln and pred_vuln:
            result = "FP"; fp += 1
        else:
            result = "FN"; fn += 1

        per_scenario[func] = {
            "scenario_id": SCENARIO_IDS.get(func, "?"),
            "ground_truth": gt,
            "predicted":    pred,
            "result":       result,
        }

    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall    = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1        = (2 * precision * recall / (precision + recall)
                 if (precision + recall) > 0 else 0.0)
    accuracy  = (tp + tn) / (tp + tn + fp + fn) if (tp+tn+fp+fn) > 0 else 0.0

    return {
        "precision": round(precision, 3),
        "recall":    round(recall,    3),
        "f1":        round(f1,        3),
        "accuracy":  round(accuracy,  3),
        "tp": tp, "tn": tn, "fp": fp, "fn": fn,
        "per_scenario": per_scenario,
    }


def run_static_only(target_file: str) -> Tuple[Dict[str, str], list]:
    """Run Agent 1 only. Any candidate flagged = VULN."""
    tracer = StaticTaintTracerAgent(verbose=False)
    candidates = tracer.analyze_file(target_file)
    flagged_funcs = {c.function for c in candidates}

    verdicts = {}
    for func in GROUND_TRUTH:
        verdicts[func] = "VULN" if func in flagged_funcs else "SAFE"
    return verdicts, candidates


def run_hybrid(target_file: str) -> Tuple[Dict[str, str], list]:
    """Run full 4-agent pipeline."""
    with open(target_file) as f:
        source = f.read()

    tracer     = StaticTaintTracerAgent(verbose=False)
    candidates = tracer.analyze_file(target_file)

    verifier   = SanitizationVerifierAgent(source, verbose=False)
    san_list   = verifier.verify_all(candidates)
    san_map    = {r.candidate_id: r for r in san_list}

    judge      = LLMSemanticJudgeAgent(verbose=False)
    llm_list   = judge.judge_all(candidates, san_map)
    llm_map    = {r.candidate_id: r for r in llm_list}

    poc_agent  = ExploitPoCAgent(verbose=False)
    poc_map    = poc_agent.generate_all(candidates, llm_map)

    verdicts = {}
    for func in GROUND_TRUTH:
        # Default to SAFE — only flag confirmed TRUE_POSITIVEs
        verdicts[func] = "SAFE"
    for cand in candidates:
        llm = llm_map.get(cand.id)
        if llm and llm.verdict == Verdict.TRUE_POSITIVE:
            verdicts[cand.function] = "VULN"

    # Build full finding records for output
    findings = []
    for cand in candidates:
        llm = llm_map.get(cand.id)
        poc = poc_map.get(cand.id)
        san = san_map.get(cand.id)
        findings.append({
            "candidate_id":   cand.id,
            "function":       cand.function,
            "pattern_type":   cand.pattern_type,
            "source_var":     cand.taint_path.source_var,
            "source_line":    cand.taint_path.source_line,
            "sink_line":      cand.taint_path.sink_line,
            "sanitization":   {
                "found":      san.sanitizer_found if san else False,
                "type":       san.sanitizer_type  if san else None,
                "sufficient": san.is_sufficient   if san else False,
                "explanation":san.explanation      if san else "",
            } if san else None,
            "llm_verdict":    llm.verdict.value    if llm else "UNCERTAIN",
            "severity":       llm.severity.value   if llm else "NONE",
            "reasoning":      llm.reasoning        if llm else "",
            "exploitability": llm.exploitability   if llm else "",
            "poc": {
                "payload":          poc.poc_payload       if poc else None,
                "http_parameter":   poc.http_parameter    if poc else None,
                "expected_effect":  poc.expected_effect   if poc else None,
                "exploitable":      poc.exploitable       if poc else False,
            } if poc else None,
        })

    return verdicts, findings


def print_table(title: str, metrics: Dict, method: str):
    """Print per-scenario results table."""
    print(f"\n{'═'*62}")
    print(f"  {title}")
    print(f"{'═'*62}")
    print(f"  {'ID':<8} {'Function':<32} {'GT':<6} {'Pred':<6} {'Result'}")
    print(f"  {'─'*56}")
    for func, row in metrics["per_scenario"].items():
        marker = "" if row["result"] in ("TP","TN") else " ← ERROR"
        print(
            f"  {row['scenario_id']:<8} {func:<32} "
            f"{row['ground_truth']:<6} {row['predicted']:<6} "
            f"{row['result']}{marker}"
        )
    print(f"\n  Precision: {metrics['precision']:.3f}  "
          f"Recall: {metrics['recall']:.3f}  "
          f"F1: {metrics['f1']:.3f}  "
          f"Accuracy: {metrics['accuracy']:.3f}")
    print(f"  TP={metrics['tp']}  TN={metrics['tn']}  "
          f"FP={metrics['fp']}  FN={metrics['fn']}")


def print_aggregate(static_m, llm_m, hybrid_m):
    """Print the aggregate Table III from the proposal."""
    print(f"\n{'═'*62}")
    print("  TABLE III — Aggregate Evaluation Metrics")
    print(f"{'═'*62}")
    print(f"  {'Method':<18} {'Prec.':<8} {'Rec.':<8} {'F1':<8} {'Acc.'}")
    print(f"  {'─'*54}")
    for label, m in [("Static-Only", static_m), ("LLM-Only", llm_m), ("Hybrid", hybrid_m)]:
        print(f"  {label:<18} {m['precision']:<8.3f} {m['recall']:<8.3f} "
              f"{m['f1']:<8.3f} {m['accuracy']:.3f}")
    print(f"  {'─'*54}")
    dp = hybrid_m['precision'] - llm_m['precision']
    dr = hybrid_m['recall']    - llm_m['recall']
    df = hybrid_m['f1']        - llm_m['f1']
    da = hybrid_m['accuracy']  - llm_m['accuracy']
    print(f"  {'Δ Hybrid vs LLM':<18} {dp:+.3f}   {dr:+.3f}   {df:+.3f}   {da:+.3f}")
    print(f"{'═'*62}\n")


def main():
    parser = argparse.ArgumentParser(description="SQLi Auditor 3-Method Evaluation")
    parser.add_argument(
        "--target",
        default=os.path.join(os.path.dirname(__file__), "target_apps", "target_app.py"),
        help="Path to target Python file",
    )
    parser.add_argument(
        "--output",
        default=os.path.join(os.path.dirname(__file__), "results", "evaluation_results.json"),
        help="Output path for JSON results",
    )
    args = parser.parse_args()

    if not os.path.exists(args.target):
        print(f"ERROR: target file not found: {args.target}")
        sys.exit(1)

    print("\n" + "█"*62)
    print("  AI-Powered SQL Injection Auditor — 3-Method Evaluation")
    print("  Liu & Calvetti · COMS 4995 AI for Security · Columbia")
    print("█"*62)
    print(f"\n  Target: {args.target}")

    # ── Method 1: Static-Only ────────────────────────────────────────────
    static_verdicts, static_candidates = run_static_only(args.target)
    static_metrics = compute_metrics(static_verdicts, GROUND_TRUTH)
    print_table("METHOD 1: Static-Only (Agent 1)", static_metrics, "Static")

    # ── Method 2: LLM-Only (baseline) ───────────────────────────────────
    llm_metrics = compute_metrics(LLM_ONLY_VERDICTS, GROUND_TRUTH)
    print_table("METHOD 2: LLM-Only (baseline, no static grounding)", llm_metrics, "LLM")
    print("\n  LLM-Only failure modes (Steenhoek et al. [2024]):")
    print("    FP on TN-01: ? placeholder flagged as VULN")
    print("    FP on TN-04: %s+params token confused with TP-03")
    print("    FN on TP-03: % format missed, confused with safe psycopg2")

    # ── Method 3: Hybrid (proposed) ─────────────────────────────────────
    hybrid_verdicts, hybrid_findings = run_hybrid(args.target)
    hybrid_metrics = compute_metrics(hybrid_verdicts, GROUND_TRUTH)
    print_table("METHOD 3: Hybrid — Full 4-Agent Pipeline", hybrid_metrics, "Hybrid")

    # ── Aggregate table ──────────────────────────────────────────────────
    print_aggregate(static_metrics, llm_metrics, hybrid_metrics)

    # ── Sample finding printout ──────────────────────────────────────────
    tp_findings = [f for f in hybrid_findings if f["llm_verdict"] == "TRUE_POSITIVE"]
    if tp_findings:
        f = tp_findings[0]
        print("  SAMPLE FINDING (CAND-002 equivalent):")
        print(f"  {'─'*56}")
        print(f"  ID:          {f['candidate_id']}  |  {f['function']}  |  {f['severity']}")
        print(f"  Source:      {f['source_var']} (line {f['source_line']})")
        print(f"  Sink line:   {f['sink_line']}")
        print(f"  Pattern:     {f['pattern_type']}")
        if f.get("poc"):
            print(f"  PoC:         {f['poc']['payload']}  (param: {f['poc']['http_parameter']})")
            print(f"  Effect:      {f['poc']['expected_effect']}")
        print()

    # ── Write JSON output ────────────────────────────────────────────────
    output = {
        "meta": {
            "project":  "AI-Powered SQL Injection Auditor",
            "authors":  ["Jia Luise Liu", "Colin Calvetti"],
            "course":   "COMS 4995 AI for Security, Columbia University",
            "target":   os.path.basename(args.target),
            "scenarios": 19,
            "note": (
                "All numbers computed from target_app.py — a 19-function "
                "synthetic corpus (16 designed scenarios + 3 stress cases "
                "beyond Agent 1's lexicon). Not an independent benchmark."
            ),
        },
        "methods": {
            "static_only": static_metrics,
            "llm_only":    {**llm_metrics, "note": "Simulated baseline per Steenhoek et al. [2024] failure modes"},
            "hybrid":      hybrid_metrics,
        },
        "delta_hybrid_vs_llm": {
            "precision": round(hybrid_metrics["precision"] - llm_metrics["precision"], 3),
            "recall":    round(hybrid_metrics["recall"]    - llm_metrics["recall"],    3),
            "f1":        round(hybrid_metrics["f1"]        - llm_metrics["f1"],        3),
            "accuracy":  round(hybrid_metrics["accuracy"]  - llm_metrics["accuracy"],  3),
        },
        "hybrid_findings": hybrid_findings,
    }

    os.makedirs(os.path.dirname(args.output), exist_ok=True)
    with open(args.output, "w") as f:
        json.dump(output, f, indent=2)
    print(f"  JSON results written → {args.output}\n")


if __name__ == "__main__":
    main()
