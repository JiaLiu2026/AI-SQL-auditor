# AI SQL Auditor

**AI-Powered SQL Injection Auditor for Python Web Applications**

Jia Luise Liu, Columbia University, B.A. Computer Science (May 2026).
Co-developed with Colin Calvetti for Columbia COMS 4995, AI for Security.
Built on [AuditZoo](https://github.com/Biscope-AI/auditzoo) by Professor
Zhuo Zhang, 2025.

---

A four-agent hybrid pipeline for detecting SQL injection vulnerabilities in
Python web applications. The system combines a static taint tracer with a
live LLM semantic judge: it enumerates source-to-sink candidates from the
code property graph, classifies sanitization, routes each candidate through
an evidence-anchored verdict from the Anthropic Claude API, and produces a
concrete exploit proof-of-concept for every confirmed finding.

| Agent | Role | Output |
|---|---|---|
| Agent 1, Static Taint Tracer | CPG and AST source-to-sink detection | `List[Candidate]` |
| Agent 2, Sanitization Verifier | None / Partial / Sufficient classification | `SanitizerCheckResult` |
| Agent 3, LLM Semantic Judge | Evidence-anchored verdict and severity | `LLMJudgeResult` |
| Agent 4, Exploit PoC Generator | HTTP payload and rendered injected SQL | `ExploitPoC` |

## Measured results

Full evaluation and discussion in `AI_SQL_Auditor_Report_IEEE.pdf`.

| Method | Precision | Recall | F1 | Accuracy |
|---|---|---|---|---|
| Static-Only | 0.889 | 0.800 | 0.842 | 0.842 |
| LLM-Only | 0.615 | 0.800 | 0.696 | 0.632 |
| **Hybrid (Ours)** | **1.000** | **0.800** | **0.889** | **0.895** |

Benchmarked against a 19-scenario labeled corpus plus three real-world
open-source Python web apps; the report documents measured wins and the
specific failure modes the system did not catch in the same voice.

## Repository layout

- `agents/` — Agent 1 to 4 implementations plus shared dataclasses.
- `target_apps/` — the 19-scenario labeled test corpus.
- `results/` — measured metrics (`evaluation_results.json`), live-run
  findings (`auditzoo_findings.json`), captured live-API session
  (`live_api_run.txt`), and the external-repo audit notes.
- `pipeline.py` — four-agent orchestrator for single-file analysis.
- `test_suite.py` — three-method evaluation runner (Static-Only, LLM-Only,
  Hybrid) over the labeled corpus.
- `run_auditzoo.py` — live Joern CPG and Anthropic API entry point.
- `requirements.txt` — Python dependencies.
- `AI_SQL_Auditor_Report_IEEE.pdf` — IEEE two-column technical report.
- `AI_SQL_Auditor_final_deck.pdf` / `.pptx` — 14-slide presentation deck.

## Requirements

```
Python 3.10+
```

The deterministic path has no external dependencies. The live LLM path
requires the Anthropic Python SDK:

```bash
pip install -r requirements.txt
export ANTHROPIC_API_KEY=sk-ant-...
```

The full `run_auditzoo.py` path additionally requires the AuditZoo framework
with Joern (JDK 21).

## Usage

Run the 3-method evaluation against the labeled corpus:

```bash
python test_suite.py
```

Run the pipeline against a single Python file:

```bash
python pipeline.py --target target_apps/target_app.py
```

Run the live Joern + Anthropic entry point:

```bash
export ANTHROPIC_API_KEY=sk-ant-...
python run_auditzoo.py
```

## Related work

- [AuditZoo](https://github.com/Biscope-AI/auditzoo) by Zhuo Zhang, 2025.
- B. Steenhoek et al., "To err is machine: Vulnerability detection
  challenges LLM reasoning," arXiv:2403.17218, 2024.
- C. Wang et al., "LLMdfa: Analyzing dataflow in code with large language
  models," arXiv:2402.10754v2, 2024.

## License

MIT License. See `LICENSE`.
