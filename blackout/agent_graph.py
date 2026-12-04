"""The pipeline as a LangGraph graph, with the Page Analyst agent as one of its nodes.

LangGraph describes a workflow as a graph:
    state   one dictionary that travels through the graph (JobState below)
    nodes   plain functions; each reads the state and returns only the keys it changes
    edges   arrows saying which node runs next; a conditional edge picks the next node in code

    decompose ──rejected──> END
        │
    detect_with_rules → page_analyst → combine_findings → apply_policy → redact → verify → decide_release → END

The graph is still almost a straight line. Writing it as a graph now means the coming
steps (the Attacker, a retry loop, human review) are new nodes and edges, not a rewrite.

Run one document:
    uv run python -m blackout.agent_graph data/generated/smoke/statement_1000.pdf data/runs/try/statement_1000.pdf
"""

import json
import os
import shutil
import sys
import time
from typing import Any, TypedDict

from langgraph.graph import END, START, StateGraph

from blackout.decompose import DocumentRejected, decompose_document
from blackout.detectors import detect_and_merge, find_repeated_values, merge_findings
from blackout.mcp_server import JOB_INPUT_FILE_NAME
from blackout.page_analyst import run_page_analyst
from blackout.pipeline import collect_rule_regexes, load_rules_for_policy
from blackout.policy import apply_policy, load_policy
from blackout.redact import redact_document
from blackout.verify import read_all_text_views, scan_for_leaks

PROJECT_FOLDER = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
JOBS_FOLDER = os.path.join(PROJECT_FOLDER, "data", "jobs")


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
    status: str
    reason: str
    step_seconds: dict[str, float]


def add_step_time(state, step_name, step_start):
    # A node returns the whole new dictionary, because LangGraph replaces a key's value.
    step_seconds = dict(state.get("step_seconds", {}))
    step_seconds[step_name] = round(time.time() - step_start, 2)
    return step_seconds


def decompose_node(state):
    step_start = time.time()
    try:
        pages = decompose_document(state["input_path"])
    except DocumentRejected as rejection:
        return {"status": "rejected", "reason": str(rejection), "pages": []}
    return {"pages": pages, "step_seconds": add_step_time(state, "decompose", step_start)}


def route_after_decompose(state):
    # A rejected file stops here, before any detector or model sees it.
    if state.get("status") == "rejected":
        return "rejected"
    return "accepted"


def detect_with_rules_node(state):
    step_start = time.time()
    region_rules = load_rules_for_policy(load_policy(state["policy_name"]))
    rule_findings = detect_and_merge(state["pages"], region_rules)
    return {"rule_findings": rule_findings, "step_seconds": add_step_time(state, "detect_with_rules", step_start)}


def page_analyst_node(state):
    step_start = time.time()
    input_name = os.path.splitext(os.path.basename(state["input_path"]))[0]
    job_folder = os.path.join(JOBS_FOLDER, input_name)
    os.makedirs(job_folder, exist_ok=True)

    # The MCP server is a separate process, so it reads the words and rule findings from a file.
    # Page images are left out: this first agent reads text only.
    job_pages = []
    for page in state["pages"]:
        job_pages.append({"page_number": page["page_number"], "words": page["words"]})
    with open(os.path.join(job_folder, JOB_INPUT_FILE_NAME), "w", encoding="utf-8") as job_file:
        json.dump({"pages": job_pages, "findings": state["rule_findings"]}, job_file)

    try:
        agent_pages = run_page_analyst(job_folder, len(state["pages"]))
    finally:
        # The job file holds the document's text, so it is deleted as soon as the agent is done.
        shutil.rmtree(job_folder, ignore_errors=True)

    agent_findings = []
    for page_result in agent_pages:
        for finding in page_result["findings"]:
            agent_findings.append(finding)
    return {"agent_findings": agent_findings, "agent_pages": agent_pages,
            "step_seconds": add_step_time(state, "page_analyst", step_start)}


def combine_findings_node(state):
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
    return {"findings": merge_findings(all_findings)}


def apply_policy_node(state):
    findings = state["findings"]
    hold_reasons = apply_policy(findings, load_policy(state["policy_name"]))
    return {"findings": findings, "hold_reasons": hold_reasons}


def redact_node(state):
    step_start = time.time()
    region_rules = load_rules_for_policy(load_policy(state["policy_name"]))
    redactions = redact_document(state["pages"], state["findings"], state["output_path"],
                                 collect_rule_regexes(region_rules))
    return {"redactions": redactions, "step_seconds": add_step_time(state, "redact", step_start)}


def verify_node(state):
    step_start = time.time()
    text_views = read_all_text_views(state["output_path"])
    leaks = scan_for_leaks(state["output_path"], state["findings"], state["redactions"], text_views)
    return {"text_views": text_views, "leaks": leaks, "step_seconds": add_step_time(state, "verify", step_start)}


def decide_release_node(state):
    # Code decides the release, never a model: any known leak or review reason holds the file.
    if len(state["leaks"]) > 0 or len(state["hold_reasons"]) > 0:
        return {"status": "held", "reason": ""}
    return {"status": "released", "reason": ""}


def build_graph():
    graph = StateGraph(JobState)
    graph.add_node("decompose", decompose_node)
    graph.add_node("detect_with_rules", detect_with_rules_node)
    graph.add_node("page_analyst", page_analyst_node)
    graph.add_node("combine_findings", combine_findings_node)
    graph.add_node("apply_policy", apply_policy_node)
    graph.add_node("redact", redact_node)
    graph.add_node("verify", verify_node)
    graph.add_node("decide_release", decide_release_node)

    graph.add_edge(START, "decompose")
    graph.add_conditional_edges("decompose", route_after_decompose, {"rejected": END, "accepted": "detect_with_rules"})
    graph.add_edge("detect_with_rules", "page_analyst")
    graph.add_edge("page_analyst", "combine_findings")
    graph.add_edge("combine_findings", "apply_policy")
    graph.add_edge("apply_policy", "redact")
    graph.add_edge("redact", "verify")
    graph.add_edge("verify", "decide_release")
    graph.add_edge("decide_release", END)
    # Compiling checks the graph, such as every node being reachable, before anything runs.
    return graph.compile()


def run_agent_pipeline(input_path, output_path, policy_name):
    """Runs one document through the graph. Returns the same keys as pipeline.sanitize_document."""
    final_state = build_graph().invoke({"input_path": input_path, "output_path": output_path,
                                        "policy_name": policy_name})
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
    }


if __name__ == "__main__":
    os.makedirs(os.path.dirname(os.path.abspath(sys.argv[2])), exist_ok=True)
    job_result = run_agent_pipeline(sys.argv[1], sys.argv[2], "external_auditor")
    print("Status: " + job_result["status"] + " " + job_result["reason"])
    print("Hold reasons: " + json.dumps(job_result["hold_reasons"]))
    print("Leaks found by the scan: " + str(len(job_result["leaks"])))
    print("Seconds per step: " + json.dumps(job_result["step_seconds"]))
    for page_result in job_result["agent_pages"]:
        print("Page " + str(page_result["page"]) + ": " + str(len(page_result["findings"])) + " agent findings in "
              + str(len(page_result["steps"])) + " turns. " + page_result["summary"])
