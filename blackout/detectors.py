"""Rule-based detectors: regular expressions with validators, and field labels.

They read word records from decompose.py and return findings. A finding looks like:
    {"page": 1, "box": [left, top, right, bottom], "category": "national_id",
     "text": "...", "detector": "rule:cnic", "confidence": 0.9, "reason": "..."}

Boxes are not padded here; redaction adds padding.
"""

import os
import re

import yaml

PROJECT_FOLDER = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SKILLS_FOLDER = os.path.join(PROJECT_FOLDER, "skills")

# These formats are the same in every country, so they live here instead of in a region pack.
UNIVERSAL_PATTERNS = [
    {"name": "email_address", "category": "email_address",
     "regex": r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"},
    {"name": "payment_card", "category": "card_number",
     "regex": r"\b\d{4}[ -]?\d{4}[ -]?\d{4}[ -]?\d{4}\b", "validator": "luhn_checksum"},
]

CONFIDENCE_REPEATED_VALUE = 0.85

# Two findings are the same thing when this share of the smaller box lies inside the larger one.
SAME_FINDING_OVERLAP = 0.6

# Values worth searching for elsewhere in the document once found.
CATEGORIES_TO_SEARCH_AGAIN = ["national_id", "iban", "account_number", "card_number", "phone_number",
                              "email_address", "person_name"]
# For these, the last four digits alone are also searched, as in "Account ending 7353".
CATEGORIES_WITH_LAST_DIGITS = ["iban", "account_number", "card_number"]

CONFIDENCE_WITH_VALIDATOR = 0.99
CONFIDENCE_PATTERN_ONLY = 0.9
CONFIDENCE_FIELD_LABEL = 0.8

# Two words on one line belong to different columns when the gap between them is wider than this
# many times the text height. A normal space is about a quarter of the text height.
COLUMN_GAP_IN_TEXT_HEIGHTS = 1.5


def load_region_rules(region_code):
    rules_path = os.path.join(SKILLS_FOLDER, "region-" + region_code, "rules.yaml")
    with open(rules_path, encoding="utf-8") as rules_file:
        return yaml.safe_load(rules_file)


def is_valid_iban(iban_text):
    # ISO 13616: move the first four characters to the end, turn letters into numbers
    # (A=10 ... Z=35), and a valid IBAN leaves a remainder of 1 when divided by 97.
    compact_iban = iban_text.replace(" ", "").upper()
    if len(compact_iban) < 15:
        return False
    rearranged = compact_iban[4:] + compact_iban[:4]

    digits_only = ""
    for character in rearranged:
        if character.isdigit():
            digits_only = digits_only + character
        elif "A" <= character <= "Z":
            digits_only = digits_only + str(ord(character) - ord("A") + 10)
        else:
            return False
    return int(digits_only) % 97 == 1


def is_valid_luhn(number_text):
    # The Luhn check used by payment cards: double every second digit from the right.
    digits = []
    for character in number_text:
        if character.isdigit():
            digits.append(int(character))
    if len(digits) < 12:
        return False

    total = 0
    position_from_right = 0
    for digit_index in range(len(digits) - 1, -1, -1):
        digit = digits[digit_index]
        if position_from_right % 2 == 1:
            digit = digit * 2
            if digit > 9:
                digit = digit - 9
        total = total + digit
        position_from_right = position_from_right + 1
    return total % 10 == 0


def passes_validator(validator_name, matched_text):
    if validator_name is None:
        return True
    if validator_name == "iban_checksum":
        return is_valid_iban(matched_text)
    if validator_name == "luhn_checksum":
        return is_valid_luhn(matched_text)
    raise ValueError("Unknown validator in rules: " + validator_name)


def union_of_boxes(boxes):
    left = boxes[0][0]
    top = boxes[0][1]
    right = boxes[0][2]
    bottom = boxes[0][3]
    for box in boxes:
        left = min(left, box[0])
        top = min(top, box[1])
        right = max(right, box[2])
        bottom = max(bottom, box[3])
    return [left, top, right, bottom]


def group_words_into_lines(words):
    """Groups words whose vertical centres line up. Returns lines sorted top to bottom."""
    lines = []
    for word in words:
        word_centre = (word["box"][1] + word["box"][3]) / 2
        word_height = word["box"][3] - word["box"][1]

        matching_line = None
        for line in lines:
            if line["page"] != word["page"]:
                continue
            if abs(line["centre"] - word_centre) < word_height / 2:
                matching_line = line
                break

        if matching_line is None:
            lines.append({"page": word["page"], "centre": word_centre, "height": word_height, "words": [word]})
        else:
            matching_line["words"].append(word)

    for line in lines:
        # The PDF stores text in drawing order, which is not always left to right.
        line["words"].sort(key=read_left_edge)
    lines.sort(key=read_page_and_centre)
    return lines


def read_left_edge(word):
    return word["box"][0]


def read_page_and_centre(line):
    return (line["page"], line["centre"])


def split_line_into_segments(line):
    """Splits a line where a wide gap separates columns, such as a label and a far-away value."""
    segments = []
    current_words = []
    for word in line["words"]:
        if len(current_words) > 0:
            gap = word["box"][0] - current_words[-1]["box"][2]
            if gap > COLUMN_GAP_IN_TEXT_HEIGHTS * line["height"]:
                segments.append(current_words)
                current_words = []
        current_words.append(word)
    if len(current_words) > 0:
        segments.append(current_words)
    return segments


def build_segment(segment_words, line_index):
    # The text is the words joined by single spaces. Each word's start offset is kept,
    # so a regular expression match can be traced back to the words it covers.
    segment_text = ""
    word_start_offsets = []
    for word in segment_words:
        if segment_text != "":
            segment_text = segment_text + " "
        word_start_offsets.append(len(segment_text))
        segment_text = segment_text + word["text"]

    return {
        "page": segment_words[0]["page"],
        "line_index": line_index,
        "words": segment_words,
        "text": segment_text,
        "word_start_offsets": word_start_offsets,
        "left": segment_words[0]["box"][0],
    }


def build_segments(words):
    segments = []
    lines = group_words_into_lines(words)
    for line_index in range(len(lines)):
        for segment_words in split_line_into_segments(lines[line_index]):
            segments.append(build_segment(segment_words, line_index))
    return segments


def find_words_in_character_span(segment, span_start, span_end):
    covered_words = []
    for word_index in range(len(segment["words"])):
        word_start = segment["word_start_offsets"][word_index]
        word_end = word_start + len(segment["words"][word_index]["text"])
        # A word is included when any of its characters falls inside the span.
        if word_start < span_end and word_end > span_start:
            covered_words.append(segment["words"][word_index])
    return covered_words


def make_finding(words, category, detector_name, confidence, reason):
    boxes = []
    texts = []
    for word in words:
        boxes.append(word["box"])
        texts.append(word["text"])
    return {
        "page": words[0]["page"],
        "box": union_of_boxes(boxes),
        "category": category,
        "text": " ".join(texts),
        "detector": detector_name,
        "confidence": confidence,
        "reason": reason,
    }


def run_pattern_rules(segments, patterns):
    findings = []
    for pattern in patterns:
        compiled_pattern = re.compile(pattern["regex"])
        validator_name = pattern.get("validator")

        for segment in segments:
            for match in compiled_pattern.finditer(segment["text"]):
                if not passes_validator(validator_name, match.group(0)):
                    continue

                matched_words = find_words_in_character_span(segment, match.start(), match.end())
                if validator_name is None:
                    confidence = CONFIDENCE_PATTERN_ONLY
                    reason = "matches the " + pattern["name"] + " format"
                else:
                    confidence = CONFIDENCE_WITH_VALIDATOR
                    reason = "matches the " + pattern["name"] + " format and passes its checksum"
                findings.append(make_finding(matched_words, pattern["category"], "rule:" + pattern["name"],
                                             confidence, reason))
    return findings


def normalise_label_text(text):
    return text.lower().strip().rstrip(":").strip()


def find_label_at_start(segment, label_words_count, label_text):
    if len(segment["words"]) < label_words_count:
        return False
    start_words = []
    for word_index in range(label_words_count):
        start_words.append(segment["words"][word_index]["text"])
    return normalise_label_text(" ".join(start_words)) == label_text


def run_field_label_rules(segments, field_labels):
    findings = []
    for field_label in field_labels:
        label_text = normalise_label_text(field_label["label"])
        label_words_count = len(label_text.split(" "))
        extra_lines = field_label.get("continues_on_next_lines", 0)

        for segment_index in range(len(segments)):
            segment = segments[segment_index]
            if not find_label_at_start(segment, label_words_count, label_text):
                continue

            # The value is either the rest of this segment ("Name: Sara Ahmed") or the
            # next segment on the same line, when a column gap separates label and value.
            value_words = segment["words"][label_words_count:]
            value_left_edge = None
            if len(value_words) == 0:
                if segment_index + 1 < len(segments):
                    next_segment = segments[segment_index + 1]
                    if next_segment["page"] == segment["page"] and next_segment["line_index"] == segment["line_index"]:
                        value_words = next_segment["words"]
            if len(value_words) == 0:
                continue
            value_left_edge = value_words[0]["box"][0]

            reason = "printed beside the label '" + field_label["label"] + "'"
            findings.append(make_finding(value_words, field_label["category"], "label:" + field_label["label"],
                                         CONFIDENCE_FIELD_LABEL, reason))

            # A wrapped value continues on the following lines, starting where the value started.
            line_to_find = segment["line_index"] + 1
            lines_added = 0
            for later_segment in segments[segment_index + 1:]:
                if lines_added >= extra_lines:
                    break
                if later_segment["page"] != segment["page"] or later_segment["line_index"] != line_to_find:
                    continue
                if abs(later_segment["left"] - value_left_edge) < 2:
                    findings.append(make_finding(later_segment["words"], field_label["category"],
                                                 "label:" + field_label["label"], CONFIDENCE_FIELD_LABEL,
                                                 reason + ", continued on the next line"))
                    lines_added = lines_added + 1
                    line_to_find = line_to_find + 1
    return findings


def share_of_smaller_box_inside(first_box, second_box):
    overlap_width = min(first_box[2], second_box[2]) - max(first_box[0], second_box[0])
    overlap_height = min(first_box[3], second_box[3]) - max(first_box[1], second_box[1])
    if overlap_width <= 0 or overlap_height <= 0:
        return 0.0
    first_area = (first_box[2] - first_box[0]) * (first_box[3] - first_box[1])
    second_area = (second_box[2] - second_box[0]) * (second_box[3] - second_box[1])
    smaller_area = min(first_area, second_area)
    if smaller_area <= 0:
        return 0.0
    return (overlap_width * overlap_height) / smaller_area


def choose_group_category(group_findings):
    # The category most detectors agree on wins. A tie goes to the more confident detector.
    votes = {}
    best_confidence = {}
    for finding in group_findings:
        category = finding["category"]
        votes[category] = votes.get(category, 0) + 1
        best_confidence[category] = max(best_confidence.get(category, 0), finding["confidence"])

    chosen_category = None
    for category in votes:
        if chosen_category is None:
            chosen_category = category
            continue
        if votes[category] > votes[chosen_category]:
            chosen_category = category
        elif votes[category] == votes[chosen_category] and best_confidence[category] > best_confidence[chosen_category]:
            chosen_category = category
    return chosen_category


def merge_findings(findings):
    """Combines findings that cover the same spot, keeping every detector's name."""
    groups = []
    for finding in findings:
        matching_group = None
        for group in groups:
            if group["page"] != finding["page"]:
                continue
            if share_of_smaller_box_inside(group["box"], finding["box"]) >= SAME_FINDING_OVERLAP:
                matching_group = group
                break

        if matching_group is None:
            groups.append({"page": finding["page"], "box": list(finding["box"]), "findings": [finding]})
        else:
            matching_group["box"] = union_of_boxes([matching_group["box"], finding["box"]])
            matching_group["findings"].append(finding)

    merged_findings = []
    for group in groups:
        detector_names = []
        reasons = []
        highest_confidence = 0
        longest_text = ""
        for finding in group["findings"]:
            # A finding that was merged before already carries a list of detectors.
            if "detectors" in finding:
                names_in_finding = finding["detectors"]
            else:
                names_in_finding = [finding["detector"]]
            for detector_name in names_in_finding:
                if detector_name not in detector_names:
                    detector_names.append(detector_name)
            if finding["reason"] not in reasons:
                reasons.append(finding["reason"])
            highest_confidence = max(highest_confidence, finding["confidence"])
            # The longest text is the most complete reading of the value, such as the whole IBAN.
            if len(finding["text"]) > len(longest_text):
                longest_text = finding["text"]

        merged_findings.append({
            "page": group["page"],
            "box": group["box"],
            "category": choose_group_category(group["findings"]),
            "text": longest_text,
            "detectors": detector_names,
            "confidence": highest_confidence,
            "reason": "; ".join(reasons),
        })
    return merged_findings


def normalise_value(text):
    # Spaces, dashes and case are ignored, so "PK03 SPCB" also matches "pk03-spcb".
    normalised_text = ""
    for character in text.lower():
        if character.isalnum() or character == "@" or character == ".":
            normalised_text = normalised_text + character
    return normalised_text


def find_value_in_segments(segments, wanted_value, category, original_page):
    """Finds every run of consecutive words in a segment whose normalised text equals the value."""
    repeated_findings = []
    for segment in segments:
        word_count = len(segment["words"])
        for first_word_index in range(word_count):
            joined_text = ""
            for last_word_index in range(first_word_index, word_count):
                joined_text = joined_text + normalise_value(segment["words"][last_word_index]["text"])
                if len(joined_text) > len(wanted_value):
                    break
                if joined_text == wanted_value:
                    matched_words = segment["words"][first_word_index:last_word_index + 1]
                    reason = "same value as a " + category + " found on page " + str(original_page)
                    repeated_findings.append(make_finding(matched_words, category, "repeat:" + category,
                                                          CONFIDENCE_REPEATED_VALUE, reason))
                    break
    return repeated_findings


def find_repeated_values(pages, merged_findings):
    all_words = []
    for page in pages:
        for word in page["words"]:
            all_words.append(word)
    segments = build_segments(all_words)

    repeated_findings = []
    for finding in merged_findings:
        if finding["category"] not in CATEGORIES_TO_SEARCH_AGAIN:
            continue
        wanted_value = normalise_value(finding["text"])
        # Very short values would match ordinary words and numbers all over the page.
        if len(wanted_value) < 4:
            continue
        for repeated_finding in find_value_in_segments(segments, wanted_value, finding["category"], finding["page"]):
            repeated_findings.append(repeated_finding)

        if finding["category"] in CATEGORIES_WITH_LAST_DIGITS:
            last_four_digits = ""
            for character in wanted_value:
                if character.isdigit():
                    last_four_digits = last_four_digits + character
            last_four_digits = last_four_digits[-4:]
            if len(last_four_digits) == 4:
                for repeated_finding in find_value_in_segments(segments, last_four_digits, "account_number_partial",
                                                               finding["page"]):
                    repeated_findings.append(repeated_finding)
    return repeated_findings


def detect_and_merge(pages, region_rules):
    """Runs the rule detectors, merges their findings, then adds repeats of each value found."""
    first_findings = run_rule_detectors(pages, region_rules)
    merged_findings = merge_findings(first_findings)

    all_findings = []
    for finding in first_findings:
        all_findings.append(finding)
    for finding in find_repeated_values(pages, merged_findings):
        all_findings.append(finding)
    # Merging again folds each repeat into the finding it duplicates, leaving only new places.
    return merge_findings(all_findings)


def run_rule_detectors(pages, region_rules):
    all_words = []
    for page in pages:
        for word in page["words"]:
            all_words.append(word)
    segments = build_segments(all_words)

    patterns = []
    for pattern in UNIVERSAL_PATTERNS:
        patterns.append(pattern)
    for pattern in region_rules.get("patterns", []):
        patterns.append(pattern)

    findings = run_pattern_rules(segments, patterns)
    for finding in run_field_label_rules(segments, region_rules.get("field_labels", [])):
        findings.append(finding)
    return findings
