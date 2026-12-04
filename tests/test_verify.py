import os

from reportlab.lib.pagesizes import A4
from reportlab.pdfgen import canvas

from blackout.verify import find_value_in_text, scan_for_leaks


def make_pdf_with_text(pdf_path, lines):
    pdf_canvas = canvas.Canvas(pdf_path, pagesize=A4)
    pdf_canvas.setFont("Helvetica", 14)
    line_from_top = 100
    for line in lines:
        pdf_canvas.drawString(72, A4[1] - line_from_top, line)
        line_from_top = line_from_top + 40
    pdf_canvas.showPage()
    pdf_canvas.save()


def make_cnic_finding():
    return {"page": 1, "box": [0, 0, 1, 1], "category": "national_id", "text": "21667-9178491-3",
            "confidence": 0.99, "action": "redact"}


def test_value_is_found_despite_spaces_and_dashes():
    assert find_value_in_text("21667-9178491-3", "CNIC 21667 9178491 3") == "full"


def test_most_of_the_digits_count_as_a_partial_leak():
    # 10 of the 13 digits are readable, which is enough to narrow down a person.
    assert find_value_in_text("21667-9178491-3", "CNIC 2166791784 ...") == "partial"


def test_short_value_does_not_match_across_neighbouring_amounts():
    # Squashed together, these amounts read "132000302050", which contains "3020".
    assert find_value_in_text("3020", "City Power Co 1,320.00 30,205.00") is None


def test_short_value_on_its_own_is_a_leak():
    assert find_value_in_text("3020", "Account ending 3020 | Page 1") == "full"


def test_long_value_glued_to_a_label_is_still_found():
    assert find_value_in_text("21667-9178491-3", "CNIC21667-9178491-3") == "full"


def test_unrelated_text_is_not_a_leak():
    assert find_value_in_text("21667-9178491-3", "Closing balance PKR 84,500.00") is None


def test_value_left_in_the_output_is_reported(tmp_path):
    # This plays the part of a broken redaction: the value was never covered.
    output_path = os.path.join(tmp_path, "leaky.pdf")
    make_pdf_with_text(output_path, ["CNIC 21667-9178491-3"])

    leaks = scan_for_leaks(output_path, [make_cnic_finding()], [])

    methods = []
    for leak in leaks:
        methods.append(leak["method"])
    assert "text_layer" in methods
    assert "ocr_200_dpi" in methods
    # Leak reports must never carry the value itself.
    for leak in leaks:
        assert "21667" not in str(leak)


def test_clean_output_has_no_leaks(tmp_path):
    output_path = os.path.join(tmp_path, "clean.pdf")
    make_pdf_with_text(output_path, ["Closing balance PKR 84,500.00"])

    assert scan_for_leaks(output_path, [make_cnic_finding()], []) == []


def test_box_with_white_inside_is_reported(tmp_path):
    output_path = os.path.join(tmp_path, "empty_box.pdf")
    make_pdf_with_text(output_path, ["Closing balance"])
    # This box sits on blank paper, so it is not solid black.
    redactions = [{"page": 1, "box": [300, 300, 400, 320]}]

    leaks = scan_for_leaks(output_path, [], redactions)

    assert len(leaks) == 1
    assert leaks[0]["method"] == "box_not_solid"
