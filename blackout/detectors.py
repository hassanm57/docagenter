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
