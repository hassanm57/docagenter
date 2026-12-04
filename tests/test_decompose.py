import os

import pytest
from reportlab.lib.pagesizes import A4
from reportlab.pdfgen import canvas

from blackout.decompose import DocumentRejected, decompose_document


def make_test_pdf(pdf_path):
    pdf_canvas = canvas.Canvas(pdf_path, pagesize=A4)
    pdf_canvas.setFont("Helvetica", 12)
    # 100 points from the left and 100 points down from the top of the page.
    pdf_canvas.drawString(100, A4[1] - 100, "Sara Ahmed")
    pdf_canvas.showPage()
    pdf_canvas.save()


def test_words_and_positions_are_extracted(tmp_path):
    pdf_path = os.path.join(tmp_path, "test.pdf")
    make_test_pdf(pdf_path)

    pages = decompose_document(pdf_path)

    assert len(pages) == 1
    words = pages[0]["words"]
    assert [words[0]["text"], words[1]["text"]] == ["Sara", "Ahmed"]

    first_box = words[0]["box"]
    assert abs(first_box[0] - 100) < 1
    # The baseline sits at 100 points from the top, so the word box must contain it.
    assert first_box[1] < 100 < first_box[3]


def test_page_is_rendered_at_200_dots_per_inch(tmp_path):
    pdf_path = os.path.join(tmp_path, "test.pdf")
    make_test_pdf(pdf_path)

    pages = decompose_document(pdf_path)

    # A4 is 8.27 inches wide.
    assert abs(pages[0]["image"].width - 1654) <= 1


def test_file_that_is_not_a_pdf_is_rejected(tmp_path):
    fake_pdf_path = os.path.join(tmp_path, "fake.pdf")
    with open(fake_pdf_path, "wb") as fake_file:
        fake_file.write(b"PK\x03\x04 this is a zip archive")

    with pytest.raises(DocumentRejected):
        decompose_document(fake_pdf_path)
