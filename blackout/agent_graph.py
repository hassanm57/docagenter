"""The pipeline as a LangGraph graph, with two agents and a loop that fixes what the Attacker finds.

LangGraph describes a workflow as a graph:
    state   one dictionary that travels through the graph (JobState below)
    nodes   plain functions; each reads the state and returns only the keys it changes
    edges   arrows saying which node runs next; a conditional edge picks the next node in code

    decompose ──rejected──> END
        │
    detect_with_rules → page_analyst → combine_findings → apply_policy → redact → verify → attacker
                                                              ▲                                │
                                                              │ fixed                          │ reports leaks
                                                          remediate  <─────────────────────────┘
                                                              │ stuck
    attacker ──clean, or out of rounds──> decide_release → END  <┘

The Attacker sees only the redacted output. When it reads something private, remediate (plain
code, not a model) finds those words in the original and adds them as findings, then the file
is redacted again and attacked again, at most MAX_REMEDIATION_ROUNDS times.

Run one document:
    uv run python -m blackout.agent_graph data/generated/smoke/statement_1000.pdf data/runs/try/statement_1000.pdf
"""

import json
import os
import shutil
import sys
import time
from typing import Any, TypedDict

from langfuse import propagate_attributes
from langgraph.graph import END, START, StateGraph

from blackout.agents import run_attacker, run_page_analyst
from blackout.decompose import DocumentRejected, decompose_document
from blackout.detectors import (
    SAME_FINDING_OVERLAP,
    detect_and_merge,
    find_repeated_values,
    group_words_into_lines,
    make_finding,
    merge_findings,
    share_of_smaller_box_inside,
)
from blackout.mcp_server import JOB_INPUT_FILE_NAME, PAGE_ANALYST_CONFIDENCE, find_words_in_line
from blackout.pipeline import collect_rule_regexes, load_rules_for_policy
from blackout.policy import apply_policy, load_policy
from blackout.redact import redact_document
from blackout.tracing import get_tracing_client, read_git_commit, read_trace_mode
from blackout.verify import read_all_text_views, scan_for_leaks

PROJECT_FOLDER = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
JOBS_FOLDER = os.path.join(PROJECT_FOLDER, "data", "jobs")

# Each round costs a full redact, verify and attack. If three fixes do not stop the leaks,
# a person should look instead of the loop trying forever.
MAX_REMEDIATION_ROUNDS = 3
# LangGraph stops a run after this many node visits, which guards against a loop bug. Each
# round visits five nodes, so the default of 25 would be too tight.
GRAPH_STEP_LIMIT = 60


class JobState(TypedDict, total=False):
    # Given when the graph starts.
    input_path: str
    output_path: str
    policy_name: str
    # Filled in by the nodes as the job moves through the graph.
    pages: list[Any]
    rule_findings: list[Any]
    agent_findings: list[Any]
    agent_pages: list[Any]
    findings: list[Any]
    hold_reasons: list[Any]
    redactions: list[Any]
    text_views: list[Any]
    leaks: list[Any]
    attack_round: int
    attacker_reports: list[Any]
    attack_history: list[Any]
    unmatched_reports: list[Any]
    attacker_reports_fixed: int
    status: str
    reason: str
    step_seconds: dict[str, float]


def add_step_time(state, step_name, step_start):
    # Steps inside the loop can run several times, so their times are added up.
    # A node returns the whole new dictionary, because LangGraph replaces a key's value.
    step_seconds = dict(state.get("step_seconds", {}))
    step_seconds[step_name] = round(step_seconds.get(step_name, 0) + time.time() - step_start, 2)
    return step_seconds


def start_node_span(node_name):
    # Each node shows as one step on the trace timeline. Nodes record counts only, because
    # the state they work on holds the whole document.
    return get_tracing_client().start_as_current_observation(name=node_name)


def count_findings_by_category(findings):
    counts = {}
    for finding in findings:
        counts[finding["category"]] = counts.get(finding["category"], 0) + 1
    return counts


def decompose_node(state):
    step_start = time.time()
    with start_node_span("decompose") as node_span:
        try:
            pages = decompose_document(state["input_path"])
        except DocumentRejected as rejection:
            node_span.update(metadata={"status": "rejected"})
            return {"status": "rejected", "reason": str(rejection), "pages": []}
        node_span.update(metadata={"page_count": len(pages)})
    return {"pages": pages, "step_seconds": add_step_time(state, "decompose", step_start)}


def route_after_decompose(state):
    # A rejected file stops here, before any detector or model sees it.
    if state.get("status") == "rejected":
        return "rejected"
    return "accepted"


def detect_with_rules_node(state):
    step_start = time.time()
    with start_node_span("detect_with_rules") as node_span:
        region_rules = load_rules_for_policy(load_policy(state["policy_name"]))
        rule_findings = detect_and_merge(state["pages"], region_rules)
        node_span.update(metadata={"rule_findings": len(rule_findings),
                                   "findings_by_category": count_findings_by_category(rule_findings)})
    return {"rule_findings": rule_findings, "step_seconds": add_step_time(state, "detect_with_rules", step_start)}


def page_analyst_node(state):
    step_start = time.time()
    input_name = os.path.splitext(os.path.basename(state["input_path"]))[0]
    job_folder = os.path.join(JOBS_FOLDER, input_name)
    os.makedirs(job_folder, exist_ok=True)

    # The MCP server is a separate process, so it reads the words and rule findings from a file.
    # Page images are left out: this agent reads text only.
    job_pages = []
    for page in state["pages"]:
        job_pages.append({"page_number": page["page_number"], "words": page["words"]})
    with open(os.path.join(job_folder, JOB_INPUT_FILE_NAME), "w", encoding="utf-8") as job_file:
        json.dump({"pages": job_pages, "findings": state["rule_findings"]}, job_file)

    with start_node_span("page_analyst") as node_span:
        try:
            agent_pages = run_page_analyst(job_folder, len(state["pages"]))
        finally:
            # The job file holds the document's text, so it is deleted as soon as the agent is done.
            shutil.rmtree(job_folder, ignore_errors=True)

        agent_findings = []
        for page_result in agent_pages:
            for finding in page_result["findings"]:
                agent_findings.append(finding)
        node_span.update(metadata={"agent_findings": len(agent_findings),
                                   "findings_by_category": count_findings_by_category(agent_findings)})
    return {"agent_findings": agent_findings, "agent_pages": agent_pages,
            "step_seconds": add_step_time(state, "page_analyst", step_start)}


def combine_findings_node(state):
    with start_node_span("combine_findings") as node_span:
        # A name the agent found once is searched for everywhere, as rule values already are.
        repeated_findings = find_repeated_values(state["pages"], state["agent_findings"])

        all_findings = []
        for finding in state["rule_findings"]:
            all_findings.append(finding)
        for finding in state["agent_findings"]:
            all_findings.append(finding)
        for finding in repeated_findings:
            all_findings.append(finding)
        # The agent can only add findings: merging never drops a rule finding, it only joins overlaps.
        merged_findings = merge_findings(all_findings)
        node_span.update(metadata={"findings": len(merged_findings)})
    return {"findings": merged_findings}


def apply_policy_node(state):
    with start_node_span("apply_policy") as node_span:
        findings = state["findings"]
        hold_reasons = apply_policy(findings, load_policy(state["policy_name"]))
        node_span.update(metadata={"findings": len(findings), "hold_reasons": len(hold_reasons)})
    return {"findings": findings, "hold_reasons": hold_reasons}


def redact_node(state):
    step_start = time.time()
    with start_node_span("redact") as node_span:
        region_rules = load_rules_for_policy(load_policy(state["policy_name"]))
        redactions = redact_document(state["pages"], state["findings"], state["output_path"],
                                     collect_rule_regexes(region_rules))
        node_span.update(metadata={"redactions": len(redactions)})
    return {"redactions": redactions, "step_seconds": add_step_time(state, "redact", step_start)}


def verify_node(state):
    step_start = time.time()
    with start_node_span("verify") as node_span:
        text_views = read_all_text_views(state["output_path"])
        leaks = scan_for_leaks(state["output_path"], state["findings"], state["redactions"], text_views)
        node_span.update(metadata={"leaks": len(leaks)})
    return {"text_views": text_views, "leaks": leaks, "step_seconds": add_step_time(state, "verify", step_start)}


def attacker_node(state):
    step_start = time.time()
    attack_round = state.get("attack_round", 0) + 1
    with start_node_span("attacker") as node_span:
        attacker_pages = run_attacker(state["output_path"], len(state["pages"]))

        attacker_reports = []
        for page_result in attacker_pages:
            for report in page_result["findings"]:
                attacker_reports.append(report)
        node_span.update(metadata={"attack_round": attack_round, "attacker_reports": len(attacker_reports),
                                   "findings_by_category": count_findings_by_category(attacker_reports)})

    attack_history = list(state.get("attack_history", []))
    attack_history.append({"round": attack_round, "reports": len(attacker_reports), "pages": attacker_pages})
    return {"attack_round": attack_round, "attacker_reports": attacker_reports, "attack_history": attack_history,
            "step_seconds": add_step_time(state, "attacker", step_start)}


def route_after_attack(state):
    if len(state["attacker_reports"]) == 0:
        return "clean"
    # attack_round counts attacks; the fixes made so far are one fewer.
    if state["attack_round"] - 1 >= MAX_REMEDIATION_ROUNDS:
        return "out_of_rounds"
    return "remediate"


def find_original_words_for_report(pages, report):
    """Finds every place the reported text appears in the original, on every page.

    Every copy is returned, not only the row the Attacker named: a pharmacy paid four times
    would otherwise take four rounds to hide, one copy per round.
    """
    word_matches = []
    for page in pages:
        for line in group_words_into_lines(page["words"]):
            matched_words = find_words_in_line(line, report["text"])
            if len(matched_words) > 0:
                word_matches.append(matched_words)
    return word_matches


def is_already_covered(new_finding, findings):
    for finding in findings:
        if finding["page"] != new_finding["page"]:
            continue
        if share_of_smaller_box_inside(finding["box"], new_finding["box"]) >= SAME_FINDING_OVERLAP:
            return True
    return False


def remediate_node(state):
    """Plain code: turns each Attacker report into findings on the original page.

    The Attacker never sees the original, so this node is the only place where its reports
    meet the original words. A report that cannot be found there is kept for a person.
    """
    with start_node_span("remediate") as node_span:
        new_findings = []
        unmatched_reports = []
        for report in state["attacker_reports"]:
            word_matches = find_original_words_for_report(state["pages"], report)
            if len(word_matches) == 0:
                # Usually an OCR misreading, such as "Raash1d"; code cannot place it safely.
                unmatched_reports.append({"page": report["page"], "category": report["category"]})
                continue
            for matched_words in word_matches:
                new_finding = make_finding(matched_words, report["category"], "attacker", PAGE_ANALYST_CONFIDENCE,
                                           "readable in the output: " + report["reason"])
                if not is_already_covered(new_finding, state["findings"]):
                    new_findings.append(new_finding)

        # A leaked name is searched for everywhere, because the same value often repeats.
        repeated_findings = find_repeated_values(state["pages"], new_findings)

        all_findings = []
        for finding in state["findings"]:
            all_findings.append(finding)
        for finding in new_findings:
            all_findings.append(finding)
        for finding in repeated_findings:
            all_findings.append(finding)
        node_span.update(metadata={"reports_fixed": len(new_findings), "unmatched_reports": len(unmatched_reports)})
    return {"findings": merge_findings(all_findings), "unmatched_reports": unmatched_reports,
            "attacker_reports_fixed": len(new_findings)}


def route_after_remediate(state):
    # If nothing new could be redacted, another round would produce the same file.
    if state.get("attacker_reports_fixed", 0) == 0:
        return "stuck"
    return "fixed"


def decide_release_node(state):
    # Code decides the release, never a model.
    hold_reasons = list(state["hold_reasons"])
    if len(state["leaks"]) > 0:
        hold_reasons.append("the leak scan read " + str(len(state["leaks"])) + " redacted values")
    if len(state.get("attacker_reports", [])) > 0:
        hold_reasons.append("the attacker still read " + str(len(state["attacker_reports"]))
                            + " private items after " + str(state["attack_round"] - 1) + " fixes")
    if len(state.get("unmatched_reports", [])) > 0:
        hold_reasons.append(str(len(state["unmatched_reports"]))
                            + " attacker reports could not be found in the original")

    status = "released"
    if len(hold_reasons) > 0:
        status = "held"
    with start_node_span("decide_release") as node_span:
        node_span.update(metadata={"status": status, "hold_reasons": len(hold_reasons)})
    return {"status": status, "reason": "", "hold_reasons": hold_reasons}


def build_graph():
    graph = StateGraph(JobState)
    graph.add_node("decompose", decompose_node)
    graph.add_node("detect_with_rules", detect_with_rules_node)
    graph.add_node("page_analyst", page_analyst_node)
    graph.add_node("combine_findings", combine_findings_node)
    graph.add_node("apply_policy", apply_policy_node)
    graph.add_node("redact", redact_node)
    graph.add_node("verify", verify_node)
    graph.add_node("attacker", attacker_node)
    graph.add_node("remediate", remediate_node)
    graph.add_node("decide_release", decide_release_node)

    graph.add_edge(START, "decompose")
    graph.add_conditional_edges("decompose", route_after_decompose, {"rejected": END, "accepted": "detect_with_rules"})
    graph.add_edge("detect_with_rules", "page_analyst")
    graph.add_edge("page_analyst", "combine_findings")
    graph.add_edge("combine_findings", "apply_policy")
    graph.add_edge("apply_policy", "redact")
    graph.add_edge("redact", "verify")
    graph.add_edge("verify", "attacker")
    graph.add_conditional_edges("attacker", route_after_attack,
                                {"clean": "decide_release", "out_of_rounds": "decide_release",
                                 "remediate": "remediate"})
    # This edge is what makes the graph a loop: fixed findings go round again.
    graph.add_conditional_edges("remediate", route_after_remediate, {"fixed": "apply_policy", "stuck": "decide_release"})
    graph.add_edge("decide_release", END)
    # Compiling checks the graph, such as every node being reachable, before anything runs.
    return graph.compile()


def record_job_scores(tracing_client, final_state):
    # Scores are numbers only: Langfuse sends them separately from spans, outside the mask.
    attack_history = final_state.get("attack_history", [])
    attacker_reports_left = 0
    if len(attack_history) > 0:
        attacker_reports_left = attack_history[-1]["reports"]
    released = 0
    if final_state["status"] == "released":
        released = 1
    tracing_client.score_current_trace(name="released", value=released, data_type="BOOLEAN")
    tracing_client.score_current_trace(name="leak_scan_leaks", value=len(final_state.get("leaks", [])))
    tracing_client.score_current_trace(name="attack_rounds", value=len(attack_history))
    tracing_client.score_current_trace(name="attacker_reports_left", value=attacker_reports_left)
    tracing_client.score_current_trace(name="hold_reasons", value=len(final_state.get("hold_reasons", [])))


def run_agent_pipeline(input_path, output_path, policy_name, session_id=None):
    """Runs one document through the graph. Returns the same keys as pipeline.sanitize_document, and more.

    The run is one Langfuse trace. session_id groups traces, such as every document of one
    evaluation run.
    """
    tracing_client = get_tracing_client()
    model_mode = os.environ.get("MODEL_MODE", "cached")
    trace_mode = read_trace_mode()
    job_error = None

    with tracing_client.start_as_current_observation(name="blackout-job", as_type="chain") as job_span:
        with propagate_attributes(trace_name="blackout-job", session_id=session_id,
                                  tags=["policy:" + policy_name, "model_mode:" + model_mode, "trace_mode:" + trace_mode],
                                  metadata={"git_commit": read_git_commit(), "policy_name": policy_name,
                                            "model_mode": model_mode, "trace_mode": trace_mode}):
            try:
                final_state = build_graph().invoke({"input_path": input_path, "output_path": output_path,
                                                    "policy_name": policy_name},
                                                   config={"recursion_limit": GRAPH_STEP_LIMIT})
            except Exception as error:
                # The error is raised again below. Catching it here keeps the job span free of
                # the error text, which could quote the document, so the trace is still sent.
                job_error = error
                job_span.update(level="ERROR", metadata={"status": "failed", "error_type": type(error).__name__})

            if job_error is None:
                job_span.update(output={"status": final_state["status"], "hold_reasons": final_state.get("hold_reasons", [])},
                                metadata={"status": final_state["status"]})
                record_job_scores(tracing_client, final_state)
    # Sending now, not at exit, means the trace is visible as soon as the job ends.
    tracing_client.flush()

    if job_error is not None:
        raise job_error
    return {
        "status": final_state["status"],
        "reason": final_state.get("reason", ""),
        "findings": final_state.get("findings", []),
        "redactions": final_state.get("redactions", []),
        "leaks": final_state.get("leaks", []),
        "hold_reasons": final_state.get("hold_reasons", []),
        "text_views": final_state.get("text_views", []),
        "step_seconds": final_state.get("step_seconds", {}),
        "agent_pages": final_state.get("agent_pages", []),
        "attack_history": final_state.get("attack_history", []),
    }


if __name__ == "__main__":
    os.makedirs(os.path.dirname(os.path.abspath(sys.argv[2])), exist_ok=True)
    job_result = run_agent_pipeline(sys.argv[1], sys.argv[2], "external_auditor")
    print("Status: " + job_result["status"] + " " + job_result["reason"])
    print("Hold reasons: " + json.dumps(job_result["hold_reasons"]))
    print("Leaks found by the scan: " + str(len(job_result["leaks"])))
    print("Seconds per step: " + json.dumps(job_result["step_seconds"]))
    for page_result in job_result["agent_pages"]:
        print("Page Analyst, page " + str(page_result["page"]) + ": " + str(len(page_result["findings"]))
              + " findings in " + str(len(page_result["steps"])) + " turns")
    for attack in job_result["attack_history"]:
        print("Attack round " + str(attack["round"]) + ": " + str(attack["reports"]) + " private items readable")
