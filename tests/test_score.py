from evaluation.score import score_dataset, wilson_interval

SENSITIVE_CATEGORIES = ["person_name", "national_id"]

GROUND_TRUTH_RECORD = {
    "document_id": "test/document",
    "coordinate_unit": "pdf_points",
    "pages": [{"page_number": 1, "width": 200, "height": 100}],
    "items": [
        {"page": 1, "category": "field_label", "field_name": "name_label", "text": "Name", "box": [10, 10, 40, 20]},
        {"page": 1, "category": "person_name", "field_name": "holder", "text": "Sara Ahmed", "box": [50, 10, 100, 20]},
        {"page": 1, "category": "national_id", "field_name": "cnic", "text": "12345-6789012-3", "box": [50, 30, 130, 40]},
        {"page": 1, "category": "balance", "field_name": "closing", "text": "PKR 84,500.00", "box": [50, 50, 120, 60]},
    ],
}


def read_metric(report, metric_name):
    for metric in report["metrics"]:
        if metric["metric"] == metric_name:
            return metric["value"]
    raise KeyError(metric_name)


def score_redactions(redaction_boxes):
    redactions = []
    for box in redaction_boxes:
        redactions.append({"page": 1, "box": box})
    predictions = [{"document_id": "test/document", "redactions": redactions}]
    return score_dataset([GROUND_TRUTH_RECORD], predictions, SENSITIVE_CATEGORIES)


def test_exact_redaction_is_perfect():
    report = score_redactions([[50, 10, 100, 20], [50, 30, 130, 40]])

    assert read_metric(report, "recall") == 1.0
    assert read_metric(report, "critical_recall") == 1.0
    assert read_metric(report, "precision") == 1.0
    assert read_metric(report, "over_redaction") == 0.0


def test_no_redaction_finds_nothing():
    report = score_redactions([])

    assert read_metric(report, "recall") == 0.0
    assert read_metric(report, "precision") is None


def test_redacting_the_whole_page_is_caught_by_over_redaction():
    report = score_redactions([[0, 0, 200, 100]])

    assert read_metric(report, "recall") == 1.0
    assert read_metric(report, "over_redaction") == 1.0


def test_covered_punctuation_is_not_over_redaction():
    record = dict(GROUND_TRUTH_RECORD)
    record["items"] = list(GROUND_TRUTH_RECORD["items"])
    # A lone full stop right after the name, inside the padded box.
    record["items"].append({"page": 1, "category": "footer_text", "field_name": "footer", "text": ".",
                            "box": [100, 10, 103, 20]})
    predictions = [{"document_id": "test/document", "redactions": [{"page": 1, "box": [50, 10, 104, 20]}]}]

    report = score_dataset([record], predictions, SENSITIVE_CATEGORIES)

    assert read_metric(report, "over_redaction") == 0.0


def test_box_that_misses_the_edge_of_a_value_does_not_count_as_found():
    # Covering 80% of the ID leaves digits readable, so it must not count for recall.
    report = score_redactions([[50, 10, 100, 20], [50, 30, 114, 40]])

    assert read_metric(report, "recall") == 0.5
    assert read_metric(report, "critical_recall") == 0.0


def test_box_on_a_safe_field_lowers_precision():
    report = score_redactions([[50, 10, 100, 20], [50, 50, 120, 60]])

    assert read_metric(report, "precision") == 0.5
    assert read_metric(report, "over_redaction") == 0.5


def test_word_by_word_boxes_over_one_name_are_all_on_target():
    # "Sara" and "Ahmed" redacted separately: each box covers under half of the whole name.
    report = score_redactions([[50, 10, 70, 20], [72, 10, 100, 20]])

    assert read_metric(report, "precision") == 1.0


def test_missing_prediction_counts_as_no_redaction():
    report = score_dataset([GROUND_TRUTH_RECORD], [], SENSITIVE_CATEGORIES)

    assert report["documents_without_prediction"] == 1
    assert read_metric(report, "recall") == 0.0


def test_wilson_interval_is_wide_for_small_counts():
    low, high = wilson_interval(4, 120)

    assert low < 0.0333 < high
    assert high - low > 0.04
