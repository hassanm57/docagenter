from blackout.detectors import (
    build_segments,
    detect_and_merge,
    is_valid_iban,
    is_valid_luhn,
    load_region_rules,
    merge_findings,
    run_rule_detectors,
)


def make_line_of_words(texts, top, first_left=40, page=1):
    # Fake word records laid out left to right, 5 points apart, each 10 points tall.
    words = []
    left = first_left
    for text in texts:
        width = len(text) * 5
        words.append({"page": page, "text": text, "box": [left, top, left + width, top + 10],
                      "source": "native", "confidence": 1.0})
        left = left + width + 3
    return words


def run_detectors_on_words(words):
    pages = [{"page_number": 1, "words": words}]
    return run_rule_detectors(pages, load_region_rules("pk"))


def find_categories(findings):
    categories = []
    for finding in findings:
        categories.append(finding["category"])
    return categories


def test_iban_checksum():
    assert is_valid_iban("GB82 WEST 1234 5698 7654 32")
    assert not is_valid_iban("GB82 WEST 1234 5698 7654 33")


def test_luhn_checksum():
    # 4111 1111 1111 1111 is the standard test card number.
    assert is_valid_luhn("4111 1111 1111 1111")
    assert not is_valid_luhn("4111 1111 1111 1112")


def test_cnic_is_found_with_its_box():
    words = make_line_of_words(["CNIC", "21667-9178491-3"], top=100)

    findings = run_detectors_on_words(words)

    cnic_findings = []
    for finding in findings:
        if finding["detector"] == "rule:cnic":
            cnic_findings.append(finding)
    assert len(cnic_findings) == 1
    assert cnic_findings[0]["box"] == words[1]["box"]


def test_iban_spanning_several_words_is_found_only_when_valid():
    valid_words = make_line_of_words(["PK03", "SPCB", "1651", "7286", "2335", "7353"], top=100)
    # Same IBAN with the last digit changed, so the checksum fails.
    invalid_words = make_line_of_words(["PK03", "SPCB", "1651", "7286", "2335", "7354"], top=200)

    assert "iban" in find_categories(run_detectors_on_words(valid_words))
    assert "iban" not in find_categories(run_detectors_on_words(invalid_words))


def test_mobile_number_is_found():
    words = make_line_of_words(["Call", "+92", "329", "7974760", "today"], top=100)

    findings = run_detectors_on_words(words)

    phone_texts = []
    for finding in findings:
        if finding["category"] == "phone_number":
            phone_texts.append(finding["text"])
    assert phone_texts == ["+92 329 7974760"]


def test_label_finds_value_in_the_next_column():
    label_words = make_line_of_words(["Account", "holder"], top=100, first_left=40)
    value_words = make_line_of_words(["Omeir", "Fidvi"], top=100, first_left=125)

    findings = run_detectors_on_words(label_words + value_words)

    names = []
    for finding in findings:
        if finding["category"] == "person_name":
            names.append(finding["text"])
    assert names == ["Omeir Fidvi"]


def test_cheque_number_after_its_label_is_found_without_the_amount_column():
    description_words = make_line_of_words(["Cheque", "no.", "303770"], top=100, first_left=40)
    amount_words = make_line_of_words(["20,000.00"], top=100, first_left=300)

    findings = run_detectors_on_words(description_words + amount_words)

    cheque_texts = []
    for finding in findings:
        if finding["category"] == "cheque_number":
            cheque_texts.append(finding["text"])
    assert cheque_texts == ["303770"]


def test_address_label_continues_onto_the_next_line():
    first_line = make_line_of_words(["Address"], top=100, first_left=40) + \
        make_line_of_words(["House", "392,", "Street", "54"], top=100, first_left=125)
    second_line = make_line_of_words(["Model", "Town,", "Lahore"], top=113, first_left=125)

    findings = run_detectors_on_words(first_line + second_line)

    addresses = []
    for finding in findings:
        if finding["category"] == "address":
            addresses.append(finding["text"])
    assert addresses == ["House 392, Street 54", "Model Town, Lahore"]


def test_overlapping_findings_merge_and_the_majority_category_wins():
    findings = [
        {"page": 1, "box": [10, 10, 100, 20], "category": "account_number", "text": "1651 7286 2335 7353",
         "detector": "rule:grouped_account_number", "confidence": 0.9, "reason": "format"},
        {"page": 1, "box": [10, 10, 100, 20], "category": "account_number", "text": "1651 7286 2335 7353",
         "detector": "label:account number", "confidence": 0.8, "reason": "label"},
        {"page": 1, "box": [10, 10, 100, 20], "category": "card_number", "text": "1651 7286 2335 7353",
         "detector": "rule:payment_card", "confidence": 0.99, "reason": "checksum"},
        {"page": 1, "box": [10, 50, 60, 60], "category": "phone_number", "text": "+92 329 7974760",
         "detector": "rule:mobile_number", "confidence": 0.9, "reason": "format"},
    ]

    merged_findings = merge_findings(findings)

    assert len(merged_findings) == 2
    assert merged_findings[0]["category"] == "account_number"
    assert len(merged_findings[0]["detectors"]) == 3


def test_repeated_account_digits_in_a_footer_are_found():
    words = make_line_of_words(["Account", "number"], top=100, first_left=40) + \
        make_line_of_words(["1651", "7286", "2335", "7353"], top=100, first_left=150) + \
        make_line_of_words(["Account", "ending", "7353", "|", "Page", "1"], top=800, first_left=40)
    pages = [{"page_number": 1, "words": words}]

    findings = detect_and_merge(pages, load_region_rules("pk"))

    footer_findings = []
    for finding in findings:
        if finding["box"][1] == 800:
            footer_findings.append(finding)
    assert len(footer_findings) == 1
    assert footer_findings[0]["category"] == "account_number_partial"
    assert footer_findings[0]["text"] == "7353"


def test_wide_gap_splits_a_line_into_columns():
    words = make_line_of_words(["Mobile"], top=100, first_left=40) + \
        make_line_of_words(["Account", "number"], top=100, first_left=320)

    segments = build_segments(words)

    texts = []
    for segment in segments:
        texts.append(segment["text"])
    assert texts == ["Mobile", "Account number"]
