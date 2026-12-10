<div align="center">

# ⬛ Blackout

**An autonomous document privacy agent that attacks its own redactions before releasing a file.**

![Status](https://img.shields.io/badge/status-in%20development-orange)
![Python](https://img.shields.io/badge/python-3.12-blue)
![Agents](https://img.shields.io/badge/agents-LangGraph-1f6feb)
![Models](https://img.shields.io/badge/models-local%20only-2ea44f)

[How it works](#how-it-works) · [Tech stack](#tech-stack) · [Evaluation](#evaluation) · [Roadmap](#roadmap) · [Full plan](PLAN.md)

</div>

---

> [!NOTE]
> **This project is in early development.** Digital PDFs are redacted end to end by a LangGraph pipeline with rules, a Page Analyst agent, and an Attacker agent that drives a remediation loop. Every job is traced in a self-hosted Langfuse. The results are benchmarked below. The Adjudicator, scans and the review app are not built yet. The complete design is in [PLAN.md](PLAN.md).

## Overview

Blackout takes a banking or KYC document and removes sensitive data from its text, its images and its hidden PDF structure. A separate attacker agent then tries to recover that data from the output. The file is released only if the attack fails.

Everything runs on your own machines. No document is sent to a cloud API.

<table>
<tr>
<th>Before</th>
<th>After</th>
</tr>
<tr>
<td>

```text
Employment Record

Name:        John Smith
ID:          12345-6789012-3
Salary:      $4,500
Address:     24 Example Street
Department:  Engineering
```

</td>
<td>

```text
Employment Record

Name:        ██████████
ID:          ███████████████
Salary:      ██████
Address:     █████████████████
Department:  Engineering
```

</td>
</tr>
</table>

<sub>The record above is made up.</sub>

## What makes it different

| | |
| --- | --- |
| 🗑️ **Real removal** | Pages are rebuilt from painted pixels into a new file, so nothing is left under the black boxes. |
| 🕵️ **Adversarial verification** | An attacker agent that never sees the original tries to recover data from the result. |
| ⚖️ **The model proposes, code decides** | A model can add redactions. It cannot remove a rule-based one or release a file. |
| 👁️ **Text and visuals** | Names and ID numbers, plus faces, signatures, QR codes, barcodes and tables. |
| 📎 **Hidden content** | Invisible text, metadata, old revisions and embedded attachments. |
| 🎯 **Policy driven** | The same document can be cleaned differently for an auditor, a vendor or a customer. |
| 🙋 **Human in the loop** | Risky cases wait for a person in a small web app. |

## How it works

```mermaid
flowchart TB
    intake["1. Intake<br/>PDF, scan or photo"]
    decompose["2. Decompose<br/>Pages, words, hidden content, attachments"]
    detect["3. Detect<br/>Rules, NER, vision model"]
    policy["4. Apply policy<br/>Redact, keep or review"]
    redact["5. Redact and rebuild<br/>New file from painted pixels"]
    verify{"6. Verify<br/>Can anything be recovered?"}
    remediate["Remediate<br/>Up to 3 rounds"]
    human_review["Human review"]
    release["7. Release<br/>Safe PDF and audit report"]

    intake --> decompose --> detect --> policy --> redact --> verify
    verify -->|leak found| remediate
    remediate --> detect
    remediate -->|still leaking| human_review
    verify -->|clean| release
    verify -->|clean but risky| human_review
    human_review -->|edited| redact
    human_review -->|approved| release
```

### The agents

Most steps are plain code. Models are used only where judgement is needed.

| Agent | Job | Can see |
| --- | --- | --- |
| **Page Analyst** | Finds sensitive data that depends on context | The original page |
| **Adjudicator** | Settles unclear findings, or asks for a person | The finding and nearby text |
| **Attacker** | Tries to recover data from the sanitized file | The output only |

Each agent reaches documents through an **MCP server** that exposes only the tools its role allows, and loads **Skills** for document types and regions when it needs them.

## Tech stack

| Area | Tools |
| --- | --- |
| Orchestration | LangGraph |
| Tool access | Model Context Protocol (own server plus the filesystem server) |
| Vision model | Qwen3-VL-8B served by llama.cpp |
| Detection | GLiNER, OpenCV YuNet, RF-DETR, zxing-cpp, RapidOCR |
| PDF handling | pypdfium2, pikepdf, ReportLab |
| Review app | FastAPI with plain HTML and JavaScript |
| Observability and evals | Self-hosted Langfuse |

## Evaluation

Quality is measured on synthetic documents with exact ground truth, using templates held out from development.

> [!IMPORTANT]
> These are **targets**. Measured results so far are in [Benchmark 1](#benchmark-1-rules-only) below.

| Metric | Target |
| --- | --- |
| Recall on critical data (ID, account, card numbers) | ≥ 98% |
| Recall across all sensitive categories | ≥ 93% |
| Precision across all sensitive categories | ≥ 85% |
| Documents with any recoverable sensitive value | ≤ 3% |
| Non-sensitive words wrongly redacted | ≤ 5% |
| Utility questions still answerable from the output | ≥ 90% |
| Deliberately planted leaks caught by the verifier | ≥ 95% |

### Benchmark 1: rules only

The first pipeline uses only rules: regular expressions, checksums, field labels and a search for values that repeat. It has no name model and no agents yet. Results are on the generated Pakistani bank statements, with 95% Wilson intervals.

| Metric | Development (40 documents) | Smoke (10 documents) | Target |
| --- | --- | --- | --- |
| Recall on critical data | **100%** (120 of 120, 96.9–100) | 100% (30 of 30) | ≥ 98% |
| Recall across all categories | 48.6% (360 of 740, 45.1–52.2) | 50.6% (90 of 178) | ≥ 93% |
| Precision | **100%** (360 of 360, 98.9–100) | 100% (90 of 90) | ≥ 85% |
| Non-sensitive words wrongly redacted | **0.0%** (0 of 3,792) | 0.0% (0 of 984) | ≤ 5% |
| Documents with a readable sensitive value | 100% (40 of 40) | 100% (10 of 10) | ≤ 3% |
| Utility questions still answerable | **100%** (240 of 240) | 100% (60 of 60) | ≥ 90% |
| Documents sent to human review | 2.5% (1 of 40) | 0% (0 of 10) | reported beside leakage |

What this shows:

- Rules are exact. Every ID, IBAN, account number, phone, email and address was found, and nothing harmless was covered.
- Rules cannot read context. Names inside transactions (only 17.6% of names were found), employers, clinic payments and cheque numbers all stayed readable, so every document still leaks. QR codes are not detected yet.
- The plain-code leak scan only checks values that were detected, so it passed 39 of 40 leaking files. Catching what detection missed is the job of the Attacker agent in week 5.
- Speed is 9.2 seconds per page on a CPU, mostly OCR.

### Benchmark 2: rules plus the Page Analyst agent

The pipeline now runs as a LangGraph graph. A Page Analyst agent (Qwen3-VL-8B, local) reads each page through an MCP server with two tools, `read_page_text` and `propose_redaction`, and proposes values the rules missed. It can only add redactions. Smoke set, 10 documents; the rules column includes the new cheque-number rule, so both columns use the same rules.

| Metric | Rules only | Rules + agent | Target |
| --- | --- | --- | --- |
| Recall on critical data | 100% (30 of 30) | 100% (30 of 30) | ≥ 98% |
| Recall across all categories | 60.1% (107 of 178) | **89.3%** (159 of 178, 83.9–93.1) | ≥ 93% |
| Sensitive values still readable | 36.3% (61 of 168) | **5.4%** (9 of 168) | — |
| Precision | 100% | 94.6% (159 of 168) | ≥ 85% |
| Non-sensitive words wrongly redacted | 0.0% | 1.0% (10 of 984) | ≤ 5% |
| Documents with a readable sensitive value | 100% (10 of 10) | 60% (6 of 10) | ≤ 3% |
| Utility questions still answerable | 100% | 98.3% (59 of 60) | ≥ 90% |
| Documents sent to human review | 0% | 90% (9 of 10) | reported beside leakage |
| Seconds per page | 9.3 | 15.7 | — |

On the 40-document development set, rules plus agent reached 85.4% recall (632 of 740, 82.7–87.8), 94.5% precision, 1.0% wrongly redacted words, 9.3% of sensitive values still readable, and 70% of documents with at least one readable value (28 of 40). Names were found 78.4% of the time and employers 70%. The agent never ran out of turns.

What this shows:

- Names went from 20% to 90% found (the rules only catch the labelled account holder), and medical payments from 0% to 90%.
- Most wrong redactions are judgement calls: a pharmacy name, and the relationship manager's phone number in the footer.
- The review rate is high because the policy sends every medical finding to a person, and the agent now finds them.
- The first run exposed a tool bug: a trailing full stop made the tool reject a correct proposal, and the agent spent its whole turn budget resending it. The fix, plus blocking repeated rejected calls, is in the history.

### Benchmark 3: adding the Attacker and the remediation loop

After redaction, an Attacker agent reads only the output file, with its own OCR, and reports anything private it can still read. It never sees the original. Plain code finds each reported value in the original, redacts every copy and runs the attack again, at most three times. A file the Attacker can still read, or whose reports code cannot place, is held for a person.

The answer key was tightened at the same time: pharmacy payments and the phone number given for the relationship manager now count as private. Numbers below use the new key, so they are not directly comparable with Benchmark 2.

| Metric | Smoke (10 documents) | Development (40 documents) | Target |
| --- | --- | --- | --- |
| Recall on critical data | 100% (30 of 30) | 100% (120 of 120) | ≥ 98% |
| Recall across all categories | 93.9% (185 of 197) | **92.7%** (747 of 806, 90.7–94.3) | ≥ 93% |
| Sensitive values still readable | 1.1% (2 of 187) | **2.5%** (19 of 766) | — |
| Precision | 95.4% | 93.8% (748 of 797) | ≥ 85% |
| Non-sensitive words wrongly redacted | 0.9% | 1.4% (51 of 3,766) | ≤ 5% |
| Documents with a readable sensitive value | 20% (2 of 10) | 35% (14 of 40) | ≤ 3% |
| Utility questions still answerable | 100% | 100% (240 of 240) | ≥ 90% |
| Documents sent to human review | 100% | 100% | reported beside leakage |
| Seconds per page | 72 | 68 | — |

What this shows:

- The Attacker found something in 32 of 40 development documents on its first attack, and the loop cleared everything it reported in all 40. Names went to 97.8% found and employers to 100%.
- What still leaks is mostly one blind spot the two agents share: "POS purchase Hilltop Pharmacy Store" often reads as an ordinary shop to both. An attacker built on the same model as the detector inherits its blind spots.
- An attacker over-reports once real leaks are gone ("my father", "your relationship manager"). Telling it that finding nothing is a good result reduced this but did not remove it.
- Every document is held, because the policy sends every medical finding to a person and every statement has one. Lowering that review rate is the Adjudicator's job.
- Each round re-runs redaction, OCR and the attack, so pages take about 70 seconds.
- QR codes are still not handled (week 4).

Traces from real documents are masked so they hold no document content. See [Evaluation](PLAN.md#evaluation) for datasets and experiments.

## Getting started

You need [uv](https://docs.astral.sh/uv/). It installs Python 3.12 and every package.

```powershell
uv sync                                          # install dependencies
uv run python evaluation/download_datasets.py    # public datasets, about 2 GB, checksum-verified
uv run python evaluation/convert_midv2020.py     # ground truth for the identity document scans
uv run python evaluation/generate_documents.py   # synthetic bank statements with exact labels
uv run pytest                                    # tests
```

To run the pipeline over a generated set and score it (outputs and `report.json` go to `data/runs/<run-name>/`):

```powershell
uv run python -m evaluation.run_evaluation --split smoke --run-name run1_rules_only
uv run python -m evaluation.run_evaluation --split smoke --run-name run2_page_analyst --use-agent   # needs the model server
```

To score predicted redaction boxes from somewhere else:

```powershell
uv run python evaluation/score.py data/ground_truth/generated_smoke.jsonl predictions.jsonl
```

To connect the model server, copy `.env.example` to `.env`, fill in the address, then check it:

```powershell
uv run python -m blackout.model_client
```

Everything is written to `data/`, which is never committed.

### Tracing with Langfuse

Langfuse runs locally in Docker. Fill in the Langfuse lines of `.env` (`.env.example` explains each), then:

```powershell
docker compose --profile langfuse up -d     # first start downloads about 3 GB of images
uv run python -m blackout.tracing           # sends a canary trace; search Langfuse for the printed value
```

Open http://localhost:3000 and sign in with `LANGFUSE_INIT_USER_EMAIL` and `LANGFUSE_INIT_USER_PASSWORD`. Each document is one trace. Inside it, graph nodes are spans, each agent's work on a page is an agent observation, model requests are generations with token counts, and MCP calls are tool observations. Scores record the release decision, leak scan hits, attack rounds and what the Attacker could still read.

`TRACE_MODE=real` (the default) keeps only names, counts, timings and IDs. Every other attribute is removed before it leaves the process, and steps that failed with an error message are not sent at all. This is an allow-list in [`blackout/tracing.py`](blackout/tracing.py), not a search for secrets, and [`tests/test_tracing.py`](tests/test_tracing.py) checks it with a canary value. Evaluation runs use `synthetic`, because generated documents hold only fake data.

## Public datasets

| Dataset | Used for | Licence |
| --- | --- | --- |
| [MIDV-2020](https://arxiv.org/pdf/2107.00396) templates and upright scans | Identity documents: fields, faces, signatures, scan noise | CC BY-SA 2.5 |
| [Gretel finance PII](https://huggingface.co/datasets/gretelai/synthetic_pii_finance_multilingual) (English) | Comparing text detectors | Apache-2.0 |

All documents and identities in both datasets are made up. MIDV-2020 face images come from [Generated Photos](https://generated.photos/).

The MIDV-2020 scans only label the face and the document corners. The converter moves the labelled fields from each clean template onto its scan, then checks the result against the scan's own face label: the average overlap is 0.92 across all 1,000 scans, and the lowest is 0.80.

## Roadmap

- [x] Project plan
- [x] **Week 1:** Langfuse, model client, document generator and scorer
- [x] **Week 2:** First end-to-end redaction of a digital PDF (rules only, benchmarked)
- [ ] **Week 3:** MCP server, LangGraph graph, Page Analyst, Skills and masked job traces (all done except Skills)
- [ ] **Week 4:** Scans, faces, signatures, codes and hidden content
- [ ] **Week 5:** Attacker agent, remediation loop and planted-fault tests (all done except planted-fault tests)
- [ ] **Week 6:** Human review web app
- [ ] **Week 7:** Benchmarks and tuning
- [ ] **Week 8:** One-command setup and demo video

## Limitations

- Blackout removes what it detects. It **cannot guarantee** that it detects everything.
- A passed verification means the attack found nothing, not that nothing is there.
- The first version targets English banking and KYC documents.

## Project documents

| File | Contents |
| --- | --- |
| [PLAN.md](PLAN.md) | Full design: architecture, threat model, evaluation and risks |
| [agents.md](agents.md) | Coding style rules for this repository |
