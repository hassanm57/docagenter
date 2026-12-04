"""Runs one document through every stage, in order.

This is a plain function for now. In week 3 the same stages become nodes of a LangGraph
graph, with subagents, retries and human review. Keeping it linear first makes each stage
easy to test on its own.

A job ends in exactly one state: released, held for review, or rejected.
"""

import time

from blackout.decompose import DocumentRejected, decompose_document
from blackout.detectors import UNIVERSAL_PATTERNS, detect_and_merge, load_region_rules
from blackout.policy import apply_policy, load_policy
from blackout.redact import redact_document
from blackout.verify import read_all_text_views, scan_for_leaks


def load_rules_for_policy(policy):
    # A policy can name several region packs; their patterns and labels are simply combined.
    combined_rules = {"patterns": [], "field_labels": []}
    for region_code in policy["region_packs"]:
        region_rules = load_region_rules(region_code)
        for pattern in region_rules.get("patterns", []):
            combined_rules["patterns"].append(pattern)
        for field_label in region_rules.get("field_labels", []):
            combined_rules["field_labels"].append(field_label)
    return combined_rules


def collect_rule_regexes(region_rules):
    rule_regexes = []
    for pattern in UNIVERSAL_PATTERNS:
        rule_regexes.append(pattern["regex"])
    for pattern in region_rules["patterns"]:
        rule_regexes.append(pattern["regex"])
    return rule_regexes


def sanitize_document(input_path, output_path, policy_name):
    step_seconds = {}
    policy = load_policy(policy_name)
    region_rules = load_rules_for_policy(policy)

    step_start = time.time()
    try:
        pages = decompose_document(input_path)
    except DocumentRejected as rejection:
        return {"status": "rejected", "reason": str(rejection), "findings": [], "redactions": [],
                "leaks": [], "hold_reasons": [], "text_views": [], "step_seconds": step_seconds}
    step_seconds["decompose"] = round(time.time() - step_start, 2)

    step_start = time.time()
    findings = detect_and_merge(pages, region_rules)
    step_seconds["detect"] = round(time.time() - step_start, 2)

    hold_reasons = apply_policy(findings, policy)

    step_start = time.time()
    redactions = redact_document(pages, findings, output_path, collect_rule_regexes(region_rules))
    step_seconds["redact"] = round(time.time() - step_start, 2)

    step_start = time.time()
    text_views = read_all_text_views(output_path)
    leaks = scan_for_leaks(output_path, findings, redactions, text_views)
    step_seconds["verify"] = round(time.time() - step_start, 2)

    # A known leak or any reason for review keeps the file from being released automatically.
    if len(leaks) > 0 or len(hold_reasons) > 0:
        status = "held"
    else:
        status = "released"

    return {
        "status": status,
        "reason": "",
        "findings": findings,
        "redactions": redactions,
        "leaks": leaks,
        "hold_reasons": hold_reasons,
        "text_views": text_views,
        "step_seconds": step_seconds,
    }
