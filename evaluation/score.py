"""Scores predicted redaction boxes against ground truth.

Metrics, as defined in PLAN.md:
    recall           share of sensitive items at least 95% covered by redaction
    critical recall  the same, for ID, account and card numbers only
    precision        share of redaction boxes that lie mostly on sensitive data,
                     or cover at least half of a sensitive item
    over-redaction   share of non-sensitive items more than half covered

Leakage and utility need the redacted output file, so they are added with the pipeline.

Predictions are a JSON Lines file with one line per document:
    {"document_id": "...", "redactions": [{"page": 1, "box": [left, top, right, bottom]}]}
Boxes use the same units as the ground truth: PDF points for generated documents,
pixels for scans.

Run from the project folder:
    uv run python evaluation/score.py data/ground_truth/generated_smoke.jsonl predictions.jsonl
"""

import json
import math
import sys

import numpy

# These will come from the recipient policy files once the policy engine exists.
DEFAULT_SENSITIVE_CATEGORIES = [
    "person_name", "national_id", "address", "phone_number", "email_address", "account_number", "iban",
    "account_number_partial", "employer_name", "medical_remark", "cheque_number", "qr_code", "date_of_birth",
    "document_number", "machine_readable_zone", "face", "face_photo", "signature", "place_of_birth",
]
CRITICAL_CATEGORIES = ["national_id", "account_number", "iban", "card_number", "document_number",
                       "machine_readable_zone"]

ITEM_COVERED_FOR_RECALL = 0.95
ITEM_COVERED_FOR_PRECISION = 0.5
BOX_ON_SENSITIVE_FOR_PRECISION = 0.5
ITEM_COVERED_FOR_OVER_REDACTION = 0.5

# PDF points are coarse next to small text, so they are measured on a finer grid.
GRID_CELLS_PER_UNIT = {"pdf_points": 4, "pixels": 1}


def read_json_lines(file_path):
    records = []
    with open(file_path, encoding="utf-8") as json_lines_file:
        for line in json_lines_file:
            if line.strip() != "":
                records.append(json.loads(line))
    return records


def read_page_sizes(ground_truth_record):
    # Generated documents list their pages; single-image datasets give one width and height.
    page_sizes = {}
    if "pages" in ground_truth_record:
        for page in ground_truth_record["pages"]:
            page_sizes[page["page_number"]] = [page["width"], page["height"]]
    else:
        page_sizes[1] = [ground_truth_record["width"], ground_truth_record["height"]]
    return page_sizes


def box_to_grid(box, grid_cells_per_unit, grid_width, grid_height):
    left = int(math.floor(box[0] * grid_cells_per_unit))
    top = int(math.floor(box[1] * grid_cells_per_unit))
    right = int(math.ceil(box[2] * grid_cells_per_unit))
    bottom = int(math.ceil(box[3] * grid_cells_per_unit))

    # Boxes are clipped to the page, because a padded box may reach past the edge.
    left = max(0, min(left, grid_width))
    right = max(0, min(right, grid_width))
    top = max(0, min(top, grid_height))
    bottom = max(0, min(bottom, grid_height))
    return left, top, right, bottom


def share_of_box_covered(box, redaction_mask, grid_cells_per_unit):
    grid_height, grid_width = redaction_mask.shape
    left, top, right, bottom = box_to_grid(box, grid_cells_per_unit, grid_width, grid_height)
    if right <= left or bottom <= top:
        return 0.0
    return float(redaction_mask[top:bottom, left:right].mean())


def build_redaction_masks(page_sizes, redactions, grid_cells_per_unit):
    redaction_masks = {}
    for page_number in page_sizes:
        page_width, page_height = page_sizes[page_number]
        grid_width = int(math.ceil(page_width * grid_cells_per_unit))
        grid_height = int(math.ceil(page_height * grid_cells_per_unit))
        redaction_masks[page_number] = numpy.zeros((grid_height, grid_width), dtype=bool)

    # Overlapping boxes simply mark the same cells, so coverage is never counted twice.
    for redaction in redactions:
        page_number = redaction.get("page", 1)
        if page_number not in redaction_masks:
            continue
        redaction_mask = redaction_masks[page_number]
        grid_height, grid_width = redaction_mask.shape
        left, top, right, bottom = box_to_grid(redaction["box"], grid_cells_per_unit, grid_width, grid_height)
        redaction_mask[top:bottom, left:right] = True

    return redaction_masks


def has_letter_or_digit(text):
    for character in text:
        if character.isalnum():
            return True
    return False


def score_document(ground_truth_record, redactions, sensitive_categories):
    grid_cells_per_unit = GRID_CELLS_PER_UNIT[ground_truth_record.get("coordinate_unit", "pixels")]
    page_sizes = read_page_sizes(ground_truth_record)
    redaction_masks = build_redaction_masks(page_sizes, redactions, grid_cells_per_unit)

    document_counts = {
        "sensitive_items": 0, "sensitive_items_found": 0,
        "critical_items": 0, "critical_items_found": 0,
        "safe_items": 0, "safe_items_over_redacted": 0,
        "redaction_boxes": len(redactions), "redaction_boxes_on_target": 0,
        "missed_items": [], "found_by_category": {}, "total_by_category": {},
    }

    sensitive_items = []
    for item in ground_truth_record["items"]:
        page_number = item.get("page", 1)
        covered_share = share_of_box_covered(item["box"], redaction_masks[page_number], grid_cells_per_unit)

        if item["category"] in sensitive_categories:
            sensitive_items.append(item)
            category = item["category"]
            document_counts["sensitive_items"] = document_counts["sensitive_items"] + 1
            document_counts["total_by_category"][category] = document_counts["total_by_category"].get(category, 0) + 1
            is_found = covered_share >= ITEM_COVERED_FOR_RECALL

            if is_found:
                document_counts["sensitive_items_found"] = document_counts["sensitive_items_found"] + 1
                document_counts["found_by_category"][category] = document_counts["found_by_category"].get(category, 0) + 1
            else:
                # The category and field are enough to debug a miss; the value itself is not stored.
                document_counts["missed_items"].append(category + "/" + item.get("field_name", ""))

            if category in CRITICAL_CATEGORIES:
                document_counts["critical_items"] = document_counts["critical_items"] + 1
                if is_found:
                    document_counts["critical_items_found"] = document_counts["critical_items_found"] + 1
        else:
            # A lone full stop or bar carries no information, and the padding of a box beside
            # it often covers it, so counting it would report harm where there is none.
            if not has_letter_or_digit(item.get("text", "x")):
                continue
            document_counts["safe_items"] = document_counts["safe_items"] + 1
            if covered_share > ITEM_COVERED_FOR_OVER_REDACTION:
                document_counts["safe_items_over_redacted"] = document_counts["safe_items_over_redacted"] + 1

    sensitive_boxes = []
    for item in sensitive_items:
        sensitive_boxes.append({"page": item.get("page", 1), "box": item["box"]})
    sensitive_masks = build_redaction_masks(page_sizes, sensitive_boxes, grid_cells_per_unit)

    # Precision is judged box by box. A box is on target if most of its own area is sensitive,
    # which credits word-by-word boxes over a long value, or if it covers most of some sensitive item,
    # which credits generously padded boxes over a short value.
    for redaction in redactions:
        page_number = redaction.get("page", 1)
        if page_number not in redaction_masks:
            continue
        if share_of_box_covered(redaction["box"], sensitive_masks[page_number], grid_cells_per_unit) >= BOX_ON_SENSITIVE_FOR_PRECISION:
            document_counts["redaction_boxes_on_target"] = document_counts["redaction_boxes_on_target"] + 1
            continue

        single_box_masks = build_redaction_masks(page_sizes, [redaction], grid_cells_per_unit)
        for item in sensitive_items:
            if item.get("page", 1) != page_number:
                continue
            item_covered = share_of_box_covered(item["box"], single_box_masks[page_number], grid_cells_per_unit)
            if item_covered >= ITEM_COVERED_FOR_PRECISION:
                document_counts["redaction_boxes_on_target"] = document_counts["redaction_boxes_on_target"] + 1
                break

    return document_counts


def wilson_interval(successes, total):
    # A 95% interval that stays sensible for small counts, unlike plus or minus two standard errors.
    if total == 0:
        return [0.0, 0.0]
    z_value = 1.96
    proportion = successes / total
    denominator = 1 + z_value * z_value / total
    centre = (proportion + z_value * z_value / (2 * total)) / denominator
    half_width = z_value * math.sqrt(proportion * (1 - proportion) / total + z_value * z_value / (4 * total * total))
    half_width = half_width / denominator
    return [round(max(0.0, centre - half_width), 4), round(min(1.0, centre + half_width), 4)]


def build_metric(name, successes, total):
    if total == 0:
        value = None
    else:
        value = round(successes / total, 4)
    return {"metric": name, "value": value, "count": str(successes) + " of " + str(total),
            "interval_95": wilson_interval(successes, total)}


def score_dataset(ground_truth_records, prediction_records, sensitive_categories):
    redactions_by_document = {}
    for prediction_record in prediction_records:
        redactions_by_document[prediction_record["document_id"]] = prediction_record["redactions"]

    totals = {
        "sensitive_items": 0, "sensitive_items_found": 0, "critical_items": 0, "critical_items_found": 0,
        "safe_items": 0, "safe_items_over_redacted": 0, "redaction_boxes": 0, "redaction_boxes_on_target": 0,
    }
    found_by_category = {}
    total_by_category = {}
    documents_without_prediction = 0

    for ground_truth_record in ground_truth_records:
        document_id = ground_truth_record["document_id"]
        if document_id in redactions_by_document:
            redactions = redactions_by_document[document_id]
        else:
            # A missing prediction counts as no redaction at all, never as a skipped document.
            redactions = []
            documents_without_prediction = documents_without_prediction + 1

        document_counts = score_document(ground_truth_record, redactions, sensitive_categories)
        for count_name in totals:
            totals[count_name] = totals[count_name] + document_counts[count_name]
        for category in document_counts["total_by_category"]:
            total_by_category[category] = total_by_category.get(category, 0) + document_counts["total_by_category"][category]
            found_by_category[category] = found_by_category.get(category, 0) + document_counts["found_by_category"].get(category, 0)

    metrics = [
        build_metric("recall", totals["sensitive_items_found"], totals["sensitive_items"]),
        build_metric("critical_recall", totals["critical_items_found"], totals["critical_items"]),
        build_metric("precision", totals["redaction_boxes_on_target"], totals["redaction_boxes"]),
        build_metric("over_redaction", totals["safe_items_over_redacted"], totals["safe_items"]),
    ]

    recall_by_category = []
    for category in sorted(total_by_category):
        recall_by_category.append(build_metric(category, found_by_category[category], total_by_category[category]))

    return {
        "document_count": len(ground_truth_records),
        "documents_without_prediction": documents_without_prediction,
        "metrics": metrics,
        "recall_by_category": recall_by_category,
    }


def print_report(report):
    print("Documents: " + str(report["document_count"])
          + " (without prediction: " + str(report["documents_without_prediction"]) + ")")
    print("")
    for metric in report["metrics"] + [None] + report["recall_by_category"]:
        if metric is None:
            print("")
            print("Recall by category")
            continue
        if metric["value"] is None:
            value_text = "n/a"
        else:
            value_text = str(round(metric["value"] * 100, 1)) + "%"
        interval_text = str(round(metric["interval_95"][0] * 100, 1)) + "-" + str(round(metric["interval_95"][1] * 100, 1)) + "%"
        print("  " + metric["metric"].ljust(24) + value_text.rjust(7) + "   " + metric["count"].ljust(14)
              + " 95% interval " + interval_text)


if __name__ == "__main__":
    if len(sys.argv) != 3:
        print("Usage: python evaluation/score.py <ground_truth.jsonl> <predictions.jsonl>")
        sys.exit(1)

    dataset_report = score_dataset(read_json_lines(sys.argv[1]), read_json_lines(sys.argv[2]),
                                   DEFAULT_SENSITIVE_CATEGORIES)
    print_report(dataset_report)
