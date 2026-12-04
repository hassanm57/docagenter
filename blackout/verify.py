"""The leak scan: plain code that hunts for every redacted value in the output file.

It knows exactly what was redacted, so it catches known data that survived. It cannot
catch data that detection never found; that is the Attacker's job, in a later phase.

A leak record never contains the value itself, so leak reports are safe to log:
    {"page": 1, "category": "national_id", "method": "ocr_200_dpi", "detail": "..."}
"""

import math

import pypdfium2
from PIL import ImageOps

from blackout.redact import get_ocr_engine

# A box counts as solid when nearly all of its pixels are this dark (0 is black, 255 white).
DARK_PIXEL_LEVEL = 40
SOLID_BOX_SHARE = 0.98
# Values with at least this many digits are also checked for partial leaks.
DIGITS_NEEDED_FOR_PARTIAL_CHECK = 8
# Seeing this share of a number's digits in a row counts as a leak, as with most of an ID.
PARTIAL_DIGIT_SHARE = 0.7
# Only values this long are searched for, because short ones match ordinary text by chance.
MINIMUM_VALUE_LENGTH = 4
# Values shorter than this must sit on word edges to count, because short ones occur by chance.
SHORT_VALUE_LENGTH = 8


def normalise_text(text):
    # Spaces, dashes and case are ignored, so "21667-9178491-3" also matches "216679178491 3".
    normalised_text = ""
    for character in text.lower():
        if character.isalnum() or character == "@":
            normalised_text = normalised_text + character
    return normalised_text


def keep_digits_only(text):
    digits = ""
    for character in text:
        if character.isdigit():
            digits = digits + character
    return digits


def build_normalised_text_with_word_edges(text):
    """Joins the normalised words and records where each word starts and ends in the result."""
    normalised_text = ""
    word_starts = set()
    word_ends = set()
    for raw_word in text.split():
        normalised_word = normalise_text(raw_word)
        if normalised_word == "":
            continue
        word_starts.add(len(normalised_text))
        normalised_text = normalised_text + normalised_word
        word_ends.add(len(normalised_text))
    return normalised_text, word_starts, word_ends


def find_value_in_text(value, text):
    """Returns 'full', 'partial' or None for how much of the value appears in the text."""
    normalised_value = normalise_text(value)
    if len(normalised_value) < MINIMUM_VALUE_LENGTH:
        return None
    normalised_text, word_starts, word_ends = build_normalised_text_with_word_edges(text)

    if len(normalised_value) < SHORT_VALUE_LENGTH:
        # Squashing the text together joins neighbouring numbers, so "1,320.00 30,205.00"
        # would contain "3020". A short value must therefore start and end on word edges.
        search_start = 0
        while True:
            position = normalised_text.find(normalised_value, search_start)
            if position == -1:
                break
            if position in word_starts and position + len(normalised_value) in word_ends:
                return "full"
            search_start = position + 1
        return None

    # Long values may be glued to a label by OCR, as in "CNIC21667-...", so edges are not required.
    if normalised_value in normalised_text:
        return "full"

    value_digits = keep_digits_only(value)
    if len(value_digits) >= DIGITS_NEEDED_FOR_PARTIAL_CHECK:
        window_length = int(math.ceil(len(value_digits) * PARTIAL_DIGIT_SHARE))
        for window_start in range(len(value_digits) - window_length + 1):
            digit_window = value_digits[window_start:window_start + window_length]
            if digit_window in normalised_text:
                return "partial"
    return None


def read_text_layer(pdf_document):
    page_texts = []
    for page_index in range(len(pdf_document)):
        text_page = pdf_document[page_index].get_textpage()
        page_texts.append(text_page.get_text_range())
        text_page.close()
    return page_texts


def render_page(pdf_document, page_index, dots_per_inch):
    return pdf_document[page_index].render(scale=dots_per_inch / 72).to_pil().convert("RGB")


def read_page_with_ocr(page_image):
    ocr_result = get_ocr_engine()(page_image)
    if ocr_result.txts is None:
        return ""
    return " ".join(ocr_result.txts)


def read_all_text_views(output_path):
    """Returns, for each page, the text found by each method the scan uses."""
    pdf_document = pypdfium2.PdfDocument(output_path)
    text_layer = read_text_layer(pdf_document)

    text_views = []
    for page_index in range(len(pdf_document)):
        ordinary_image = render_page(pdf_document, page_index, 200)
        # Higher resolution and stronger contrast can bring out faint marks at box edges.
        detailed_image = ImageOps.autocontrast(render_page(pdf_document, page_index, 300).convert("L"), cutoff=2)
        text_views.append({
            "text_layer": text_layer[page_index],
            "ocr_200_dpi": read_page_with_ocr(ordinary_image),
            "ocr_300_dpi_contrast": read_page_with_ocr(detailed_image.convert("RGB")),
        })
    pdf_document.close()
    return text_views


def check_boxes_are_solid(output_path, redactions):
    leaks = []
    pdf_document = pypdfium2.PdfDocument(output_path)
    scale = 200 / 72
    page_images = {}

    for redaction in redactions:
        page_index = redaction["page"] - 1
        if page_index not in page_images:
            page_images[page_index] = render_page(pdf_document, page_index, 200).convert("L")
        page_image = page_images[page_index]

        # One pixel inside each edge, because anti-aliasing softens the very edge of a box.
        left = int(redaction["box"][0] * scale) + 1
        top = int(redaction["box"][1] * scale) + 1
        right = int(redaction["box"][2] * scale) - 1
        bottom = int(redaction["box"][3] * scale) - 1
        if right <= left or bottom <= top:
            continue

        # The histogram counts how many pixels have each grey level from 0 (black) to 255 (white).
        grey_level_counts = page_image.crop((left, top, right, bottom)).histogram()
        dark_count = 0
        pixel_count = 0
        for grey_level in range(256):
            pixel_count = pixel_count + grey_level_counts[grey_level]
            if grey_level <= DARK_PIXEL_LEVEL:
                dark_count = dark_count + grey_level_counts[grey_level]
        if dark_count / pixel_count < SOLID_BOX_SHARE:
            leaks.append({"page": redaction["page"], "category": "unknown", "method": "box_not_solid",
                          "detail": str(round(100 * dark_count / pixel_count, 1)) + "% of the box is dark"})
    pdf_document.close()
    return leaks


def scan_for_leaks(output_path, findings, redactions, text_views=None):
    """Returns a list of leaks. An empty list means this scan found nothing, not that nothing is there.

    text_views can be passed in when the caller already read the output, because OCR is slow.
    """
    redacted_findings = []
    for finding in findings:
        if finding["action"] == "redact":
            redacted_findings.append(finding)

    leaks = []

    with open(output_path, "rb") as output_file:
        output_bytes = output_file.read()
    pdf_document = pypdfium2.PdfDocument(output_path)
    metadata_text = " ".join(pdf_document.get_metadata_dict().values())
    pdf_document.close()

    for finding in redacted_findings:
        value = finding["text"]
        if len(normalise_text(value)) < MINIMUM_VALUE_LENGTH:
            continue
        # Raw bytes catch text left in an uncompressed stream or a file-level object.
        if value.encode("utf-8") in output_bytes:
            leaks.append({"page": finding["page"], "category": finding["category"], "method": "raw_bytes",
                          "detail": "value found in the file bytes"})
        if find_value_in_text(value, metadata_text) is not None:
            leaks.append({"page": finding["page"], "category": finding["category"], "method": "metadata",
                          "detail": "value found in the metadata"})

    if text_views is None:
        text_views = read_all_text_views(output_path)
    for page_index in range(len(text_views)):
        for method_name in text_views[page_index]:
            page_text = text_views[page_index][method_name]
            for finding in redacted_findings:
                how_much = find_value_in_text(finding["text"], page_text)
                if how_much is not None:
                    leaks.append({"page": page_index + 1, "category": finding["category"], "method": method_name,
                                  "detail": how_much + " value found"})

    for leak in check_boxes_are_solid(output_path, redactions):
        leaks.append(leak)
    return leaks
