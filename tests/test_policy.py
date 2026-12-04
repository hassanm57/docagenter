from blackout.policy import apply_policy, load_policy


def make_finding(category, confidence=0.9):
    return {"page": 1, "box": [0, 0, 10, 10], "category": category, "text": "x", "confidence": confidence}


def test_auditor_policy_redacts_identities_and_keeps_amounts():
    findings = [make_finding("person_name"), make_finding("transaction_amount")]

    apply_policy(findings, load_policy("external_auditor"))

    assert findings[0]["action"] == "redact"
    assert findings[1]["action"] == "keep"


def test_unlisted_category_is_redacted_by_default():
    findings = [make_finding("some_new_category")]

    apply_policy(findings, load_policy("external_auditor"))

    assert findings[0]["action"] == "redact"


def test_medical_remark_is_redacted_and_holds_the_job():
    findings = [make_finding("medical_remark")]

    hold_reasons = apply_policy(findings, load_policy("external_auditor"))

    assert findings[0]["action"] == "redact"
    assert findings[0]["needs_review"]
    assert hold_reasons == ["medical_remark on page 1"]


def test_low_confidence_finding_holds_the_job_but_stays_redacted():
    findings = [make_finding("person_name", confidence=0.4)]

    hold_reasons = apply_policy(findings, load_policy("external_auditor"))

    assert findings[0]["action"] == "redact"
    assert len(hold_reasons) == 1
