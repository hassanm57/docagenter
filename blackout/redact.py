"""Paints redactions into page pixels and writes a completely new PDF.

The output is built from the painted images only, so there is no original object left
underneath a box to recover: no hidden text, metadata, annotations or attachments.
The searchable text layer is read by OCR from the painted image, so it can only contain
what is visible there.
"""

import re

from PIL import ImageDraw
from reportlab.lib.utils import ImageReader
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfgen import canvas

from blackout.decompose import POINTS_PER_INCH, RENDER_DOTS_PER_INCH

# Padding grows with the text height, so large and small text are covered equally well.
PADDING_SHARE_OF_HEIGHT = 0.15
MINIMUM_PADDING_IN_POINTS = 1.0
# An OCR line mostly inside a redaction box is the box itself misread, so it is left out.
OCR_LINE_INSIDE_REDACTION = 0.5
TEXT_LAYER_FONT = "Helvetica"

ocr_engine = None


def get_ocr_engine():
    # The OCR models take a few seconds to load, so they are loaded once and reused.
    global ocr_engine
    if ocr_engine is None:
        from rapidocr import RapidOCR
        ocr_engine = RapidOCR()
    return ocr_engine


def pad_box(box):
    box_height = box[3] - box[1]
    padding = max(MINIMUM_PADDING_IN_POINTS, box_height * PADDING_SHARE_OF_HEIGHT)
    return [box[0] - padding, box[1] - padding, box[2] + padding, box[3] + padding]


def points_to_pixels(box_in_points):
    scale = RENDER_DOTS_PER_INCH / POINTS_PER_INCH
    box_in_pixels = []
    for coordinate in box_in_points:
        box_in_pixels.append(coordinate * scale)
    return box_in_pixels


def paint_redaction_boxes(page_image, redaction_boxes_in_pixels):
    drawing = ImageDraw.Draw(page_image)
    for redaction_box in redaction_boxes_in_pixels:
        # Painting into the pixels destroys the data. A PDF annotation would only sit on top of it.
        drawing.rectangle(redaction_box, fill="black")
    return page_image


def read_text_lines_with_ocr(page_image):
    ocr_result = get_ocr_engine()(page_image)
    text_lines = []
    if ocr_result.boxes is None:
        return text_lines

    for line_index in range(len(ocr_result.txts)):
        corner_points = ocr_result.boxes[line_index]
        left = min(corner_points[0][0], corner_points[3][0])
        top = min(corner_points[0][1], corner_points[1][1])
        right = max(corner_points[1][0], corner_points[2][0])
        bottom = max(corner_points[2][1], corner_points[3][1])
        text_lines.append({
            "text": ocr_result.txts[line_index],
            "box": [float(left), float(top), float(right), float(bottom)],
            "confidence": float(ocr_result.scores[line_index]),
        })
    return text_lines


def share_of_box_inside_other(inner_box, outer_box):
    overlap_width = min(inner_box[2], outer_box[2]) - max(inner_box[0], outer_box[0])
    overlap_height = min(inner_box[3], outer_box[3]) - max(inner_box[1], outer_box[1])
    if overlap_width <= 0 or overlap_height <= 0:
        return 0.0
    inner_area = (inner_box[2] - inner_box[0]) * (inner_box[3] - inner_box[1])
    if inner_area <= 0:
        return 0.0
    return (overlap_width * overlap_height) / inner_area


def blank_out_sensitive_text(line_text, redacted_values, rule_patterns):
    """Replaces anything that looks sensitive with spaces, keeping the line's length."""
    cleaned_text = line_text

    for compiled_pattern in rule_patterns:
        for match in compiled_pattern.finditer(cleaned_text):
            cleaned_text = cleaned_text[:match.start()] + " " * (match.end() - match.start()) + cleaned_text[match.end():]

    # A redacted value is matched without case, in case OCR read it from a missed spot.
    lowercase_text = cleaned_text.lower()
    for redacted_value in redacted_values:
        lowercase_value = redacted_value.lower()
        if len(lowercase_value) < 3:
            continue
        search_start = 0
        while True:
            position = lowercase_text.find(lowercase_value, search_start)
            if position == -1:
                break
            end_position = position + len(lowercase_value)
            cleaned_text = cleaned_text[:position] + " " * len(lowercase_value) + cleaned_text[end_position:]
            lowercase_text = cleaned_text.lower()
            search_start = end_position
    return cleaned_text


def build_text_layer_lines(page_image, redaction_boxes_in_pixels, redacted_values, rule_patterns):
    text_layer_lines = []
    for text_line in read_text_lines_with_ocr(page_image):
        is_inside_redaction = False
        for redaction_box in redaction_boxes_in_pixels:
            if share_of_box_inside_other(text_line["box"], redaction_box) >= OCR_LINE_INSIDE_REDACTION:
                is_inside_redaction = True
                break
        if is_inside_redaction:
            continue

        cleaned_text = blank_out_sensitive_text(text_line["text"], redacted_values, rule_patterns)
        if cleaned_text.strip() == "":
            continue
        text_layer_lines.append({"text": cleaned_text, "box": text_line["box"]})
    return text_layer_lines


def draw_invisible_text_line(pdf_canvas, text_line, page_height_in_points):
    scale = POINTS_PER_INCH / RENDER_DOTS_PER_INCH
    left = text_line["box"][0] * scale
    top = text_line["box"][1] * scale
    right = text_line["box"][2] * scale
    bottom = text_line["box"][3] * scale

    font_size = max(1.0, (bottom - top) * 0.8)
    natural_width = pdfmetrics.stringWidth(text_line["text"], TEXT_LAYER_FONT, font_size)
    if natural_width <= 0:
        return

    text_object = pdf_canvas.beginText()
    # Render mode 3 draws no ink: the text can be searched and copied but is never seen.
    text_object.setTextRenderMode(3)
    text_object.setFont(TEXT_LAYER_FONT, font_size)
    # Stretching the text to the OCR box width makes a selection line up with the image.
    text_object.setHorizScale(100 * (right - left) / natural_width)
    text_object.setTextOrigin(left, page_height_in_points - bottom + font_size * 0.2)
    text_object.textLine(text_line["text"])
    pdf_canvas.drawText(text_object)


def redact_document(pages, findings, output_path, rule_regexes):
    """Writes the redacted PDF. Returns the padded redaction boxes, in points, for scoring and checks."""
    rule_patterns = []
    for rule_regex in rule_regexes:
        rule_patterns.append(re.compile(rule_regex))

    redacted_values = []
    for finding in findings:
        if finding["action"] == "redact":
            redacted_values.append(finding["text"])

    # Invariant mode leaves out creation times, and the title says nothing about the content.
    pdf_canvas = canvas.Canvas(output_path, invariant=1)
    pdf_canvas.setTitle("Redacted document")
    pdf_canvas.setAuthor("")
    pdf_canvas.setCreator("")
    pdf_canvas.setProducer("")

    all_redactions = []
    for page in pages:
        page_redactions_in_pixels = []
        for finding in findings:
            if finding["page"] != page["page_number"] or finding["action"] != "redact":
                continue
            padded_box = pad_box(finding["box"])
            all_redactions.append({"page": page["page_number"], "box": padded_box})
            page_redactions_in_pixels.append(points_to_pixels(padded_box))

        # The page image is copied, so the original stays intact for review and verification.
        painted_image = paint_redaction_boxes(page["image"].copy(), page_redactions_in_pixels)
        text_layer_lines = build_text_layer_lines(painted_image, page_redactions_in_pixels, redacted_values,
                                                  rule_patterns)

        pdf_canvas.setPageSize((page["width"], page["height"]))
        pdf_canvas.drawImage(ImageReader(painted_image), 0, 0, width=page["width"], height=page["height"])
        for text_line in text_layer_lines:
            draw_invisible_text_line(pdf_canvas, text_line, page["height"])
        pdf_canvas.showPage()

    pdf_canvas.save()
    return all_redactions
