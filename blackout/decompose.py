"""Turns a PDF into page images and word records.

Every later stage reads only these two things, so nothing in the original file is
seen by accident. Positions are in PDF points (1/72 inch), measured from the top-left
corner of the page.

A word record looks like:
    {"page": 1, "text": "Sara", "box": [left, top, right, bottom], "source": "native", "confidence": 1.0}
"""

import os

import pypdfium2

RENDER_DOTS_PER_INCH = 200
POINTS_PER_INCH = 72
MAXIMUM_PAGE_COUNT = 20
MAXIMUM_FILE_BYTES = 20 * 1024 * 1024


class DocumentRejected(Exception):
    """Raised when a file must not be processed, with a reason a person can read."""


def check_file_before_opening(pdf_path):
    file_size = os.path.getsize(pdf_path)
    if file_size > MAXIMUM_FILE_BYTES:
        raise DocumentRejected("File is larger than " + str(MAXIMUM_FILE_BYTES // (1024 * 1024)) + " MB")

    # Checking the first bytes stops an image or archive renamed to .pdf from reaching the parser.
    with open(pdf_path, "rb") as pdf_file:
        first_bytes = pdf_file.read(5)
    if first_bytes != b"%PDF-":
        raise DocumentRejected("File is not a PDF")


def extract_words(pdf_page, page_number):
    page_height = pdf_page.get_height()
    text_page = pdf_page.get_textpage()

    words = []
    current_text = ""
    current_box = None
    character_count = text_page.count_chars()

    for character_index in range(character_count):
        character = text_page.get_text_range(character_index, 1)

        # A space or line break ends the current word.
        if character.strip() == "":
            if current_text != "":
                words.append({"page": page_number, "text": current_text, "box": current_box,
                              "source": "native", "confidence": 1.0})
            current_text = ""
            current_box = None
            continue

        # The loose box uses the font's full height, so accents and descenders stay inside it.
        left, bottom, right, top = text_page.get_charbox(character_index, loose=True)
        # PDFium measures from the bottom of the page; everything here measures from the top.
        character_box = [left, page_height - top, right, page_height - bottom]

        if current_box is None:
            current_box = character_box
        else:
            current_box = [
                min(current_box[0], character_box[0]),
                min(current_box[1], character_box[1]),
                max(current_box[2], character_box[2]),
                max(current_box[3], character_box[3]),
            ]
        current_text = current_text + character

    if current_text != "":
        words.append({"page": page_number, "text": current_text, "box": current_box,
                      "source": "native", "confidence": 1.0})

    for word in words:
        rounded_box = []
        for coordinate in word["box"]:
            rounded_box.append(round(coordinate, 2))
        word["box"] = rounded_box

    text_page.close()
    return words


def decompose_document(pdf_path):
    """Returns a list of pages, each with its size, its rendered image and its words."""
    check_file_before_opening(pdf_path)

    try:
        pdf_document = pypdfium2.PdfDocument(pdf_path)
    except pypdfium2.PdfiumError as open_error:
        # PDFium reports a password-protected file as an open error.
        raise DocumentRejected("PDF could not be opened (damaged or password-protected): " + str(open_error))

    try:
        if len(pdf_document) > MAXIMUM_PAGE_COUNT:
            raise DocumentRejected("PDF has more than " + str(MAXIMUM_PAGE_COUNT) + " pages")

        pages = []
        render_scale = RENDER_DOTS_PER_INCH / POINTS_PER_INCH
        for page_index in range(len(pdf_document)):
            pdf_page = pdf_document[page_index]
            page_number = page_index + 1

            page_image = pdf_page.render(scale=render_scale).to_pil().convert("RGB")
            pages.append({
                "page_number": page_number,
                "width": round(pdf_page.get_width(), 2),
                "height": round(pdf_page.get_height(), 2),
                "image": page_image,
                "words": extract_words(pdf_page, page_number),
            })
            pdf_page.close()
    finally:
        pdf_document.close()

    return pages
