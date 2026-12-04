import os

import pypdfium2
from reportlab.lib.pagesizes import A4
from reportlab.pdfgen import canvas

from blackout.decompose import decompose_document
from blackout.redact import pad_box, redact_document


def make_original_pdf(pdf_path):
    pdf_canvas = canvas.Canvas(pdf_path, pagesize=A4)
    pdf_canvas.setAuthor("Sara Ahmed")
    pdf_canvas.setFont("Helvetica", 14)
    pdf_canvas.drawString(72, A4[1] - 100, "CNIC 21667-9178491-3")
    pdf_canvas.drawString(72, A4[1] - 140, "Closing balance PKR 84,500.00")
    pdf_canvas.showPage()
    pdf_canvas.save()


def redact_the_cnic(tmp_path):
    original_path = os.path.join(tmp_path, "original.pdf")
    output_path = os.path.join(tmp_path, "redacted.pdf")
    make_original_pdf(original_path)

    pages = decompose_document(original_path)
    cnic_word = None
    for word in pages[0]["words"]:
        if word["text"] == "21667-9178491-3":
            cnic_word = word
    findings = [{"page": 1, "box": cnic_word["box"], "category": "national_id", "text": cnic_word["text"],
                 "confidence": 0.99, "action": "redact"}]

    redactions = redact_document(pages, findings, output_path, [r"\b\d{5}-\d{7}-\d\b"])
    return output_path, redactions


def test_redacted_value_is_gone_from_text_and_bytes(tmp_path):
    output_path, redactions = redact_the_cnic(tmp_path)

    output_document = pypdfium2.PdfDocument(output_path)
    output_text = output_document[0].get_textpage().get_text_range()
    output_document.close()
    with open(output_path, "rb") as output_file:
        output_bytes = output_file.read()

    assert "21667" not in output_text
    assert b"21667" not in output_bytes
    # The kept balance must still be searchable, read back by OCR from the painted image.
    assert "84,500.00" in output_text


def test_original_metadata_is_not_copied(tmp_path):
    output_path, redactions = redact_the_cnic(tmp_path)

    output_document = pypdfium2.PdfDocument(output_path)
    metadata = output_document.get_metadata_dict()
    output_document.close()

    assert metadata["Author"] == ""
    assert metadata["Title"] == "Redacted document"


def test_redaction_box_is_solid_black_in_the_output(tmp_path):
    output_path, redactions = redact_the_cnic(tmp_path)

    output_document = pypdfium2.PdfDocument(output_path)
    scale = 200 / 72
    output_image = output_document[0].render(scale=scale).to_pil().convert("L")
    output_document.close()

    box = redactions[0]["box"]
    centre_x = int((box[0] + box[2]) / 2 * scale)
    centre_y = int((box[1] + box[3]) / 2 * scale)
    assert output_image.getpixel((centre_x, centre_y)) < 10


def test_padding_grows_with_text_height():
    # Padding is 15% of the height: 1.5 points for 10-point text, 6 points for 40-point text.
    small_box = pad_box([0, 0, 50, 10])
    large_box = pad_box([0, 0, 50, 40])

    assert small_box == [-1.5, -1.5, 51.5, 11.5]
    assert large_box == [-6.0, -6.0, 56.0, 46.0]


def test_tiny_text_still_gets_one_point_of_padding():
    tiny_box = pad_box([0, 0, 20, 4])

    assert tiny_box == [-1.0, -1.0, 21.0, 5.0]
