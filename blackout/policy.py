"""Decides what happens to each finding: redact, keep, or redact and ask a person.

This is plain code on purpose. The same findings and policy always give the same result,
which makes it easy to test and easy to explain in an audit.
"""

import os

import yaml

PROJECT_FOLDER = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
POLICIES_FOLDER = os.path.join(PROJECT_FOLDER, "policies")
ALLOWED_ACTIONS = ["redact", "keep", "review"]


def load_policy(policy_name):
    policy_path = os.path.join(POLICIES_FOLDER, policy_name + ".yaml")
    with open(policy_path, encoding="utf-8") as policy_file:
        policy = yaml.safe_load(policy_file)

    # A typo such as "redcat" must stop the run, not silently keep a sensitive value.
    if policy["default_action"] not in ALLOWED_ACTIONS:
        raise ValueError("Unknown default action in policy " + policy_name + ": " + policy["default_action"])
    for category in policy["actions"]:
        if policy["actions"][category] not in ALLOWED_ACTIONS:
            raise ValueError("Unknown action for " + category + " in policy " + policy_name)
    return policy


def apply_policy(findings, policy):
    """Adds an action to every finding and returns the reasons, if any, to hold the job for review."""
    hold_reasons = []
    always_review_categories = policy.get("always_review_categories", [])
    confidence_threshold = policy.get("review_when_confidence_below", 0)

    for finding in findings:
        category = finding["category"]
        action = policy["actions"].get(category, policy["default_action"])

        needs_person = False
        if action == "review":
            needs_person = True
        if category in always_review_categories:
            needs_person = True
        if finding["confidence"] < confidence_threshold and action != "keep":
            needs_person = True

        if needs_person:
            # A finding waiting for review stays redacted, so nothing leaks while it waits.
            finding["action"] = "redact"
            finding["needs_review"] = True
            reason = category + " on page " + str(finding["page"])
            if reason not in hold_reasons:
                hold_reasons.append(reason)
        else:
            finding["action"] = action
            finding["needs_review"] = False

    return hold_reasons
