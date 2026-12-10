"""The MCP server that gives each agent its tools, and nothing more.

MCP (Model Context Protocol) is a standard way to hand tools to a model. This server runs
as its own process and talks to the agent over stdin and stdout. It starts in one of two
roles, and each role sees different data and offers different tools:

    page_analyst  reads the original words and rule findings from a job folder
                  tools: read_page_text, propose_redaction
    attacker      reads only the redacted output PDF, with its own fresh OCR
                  tools: read_output_page_text, report_leak

No role has a tool to remove a redaction, write a file or release a document, so no agent
can do those things however confused it gets.

The server is a separate process, so it cannot share Python objects with the pipeline.
For the Page Analyst, the pipeline writes the job into a folder first:
    <job folder>/page_analyst_input.json
        {"pages": [{"page_number": 1, "words": [...]}], "findings": [...rule findings...]}

The agents start this server themselves; it is not run by hand:
    python -m blackout.mcp_server --role page_analyst --job-folder data/jobs/statement_1000
    python -m blackout.mcp_server --role attacker --output-pdf data/runs/run3/statement_1000.pdf
"""

import argparse
import json
import os
from typing import Any

import pypdfium2
from mcp.server.mcpserver import MCPServer

from blackout.decompose import POINTS_PER_INCH, RENDER_DOTS_PER_INCH
from blackout.detectors import group_words_into_lines, split_line_into_segments, union_of_boxes
from blackout.redact import read_text_lines_with_ocr

JOB_INPUT_FILE_NAME = "page_analyst_input.json"

# The categories the external auditor policy redacts and that context can reveal.
CATEGORIES_THE_AGENT_CAN_PROPOSE = [
    "person_name",
    "employer_name",
    "medical_remark",
    "cheque_number",
    "address",
    "date_of_birth",
    "national_id",
    "account_number",
    "phone_number",
    "email_address",
    "card_number",
]

# A fixed value, because a model's own confidence numbers are not reliable. It sits above
# the policy's review threshold, so agent findings are redacted without holding every job.
PAGE_ANALYST_CONFIDENCE = 0.7


def read_job_input(job_folder):
    with open(os.path.join(job_folder, JOB_INPUT_FILE_NAME), encoding="utf-8") as job_file:
        return json.load(job_file)


def find_covering_category(word, findings):
    """Returns the category of the finding that covers this word, or None."""
    centre_x = (word["box"][0] + word["box"][2]) / 2
    centre_y = (word["box"][1] + word["box"][3]) / 2
    for finding in findings:
        if finding["page"] != word["page"]:
            continue
        box = finding["box"]
        if box[0] <= centre_x <= box[2] and box[1] <= centre_y <= box[3]:
            return finding["category"]
    return None


def build_page_lines(job_input, page_number):
    page_words = []
    for page in job_input["pages"]:
        if page["page_number"] == page_number:
            page_words = page["words"]
    return group_words_into_lines(page_words)


def describe_line(line, findings):
    """Turns one line into text, hiding values the rules already redact."""
    segment_texts = []
    for segment_words in split_line_into_segments(line):
        parts = []
        previous_marker = None
        for word in segment_words:
            category = find_covering_category(word, findings)
            if category is None:
                parts.append(word["text"])
                previous_marker = None
                continue
            marker = "[redacted " + category + "]"
            # One marker per redacted value, not one per word, keeps the line readable.
            if marker != previous_marker:
                parts.append(marker)
            previous_marker = marker
        segment_texts.append(" ".join(parts))
    # " | " shows where columns split, so the model can tell a description from an amount.
    return " | ".join(segment_texts)


def normalise_for_matching(text):
    # Only letters and digits count, so a full stop or comma after a word, as in
    # "+92 91 8971256.", never stops a correct proposal from matching.
    normalised_text = ""
    for character in text.lower():
        if character.isalnum():
            normalised_text = normalised_text + character
    return normalised_text


def find_words_in_line(line, exact_text):
    """Returns the consecutive words of the line that spell exact_text, or an empty list."""
    wanted_text = normalise_for_matching(exact_text)
    if wanted_text == "":
        return []
    line_words = line["words"]
    for first_word_index in range(len(line_words)):
        joined_text = ""
        for last_word_index in range(first_word_index, len(line_words)):
            joined_text = joined_text + normalise_for_matching(line_words[last_word_index]["text"])
            if joined_text == wanted_text:
                return line_words[first_word_index:last_word_index + 1]
            if not wanted_text.startswith(joined_text):
                break
    return []


def build_page_analyst_server(job_folder):
    job_input = read_job_input(job_folder)
    page_count = len(job_input["pages"])

    # Logging stays at WARNING because stdout carries the protocol itself, and chatter on
    # the wrong stream would break it.
    server = MCPServer("blackout-page-analyst", log_level="WARNING")

    @server.tool()
    def read_page_text(page_number: int) -> str:
        """Returns the text of one page as numbered lines (L1, L2, ...).

        Columns are separated by ' | '. Values the rules already redact are shown as
        [redacted category] and need no proposal.
        """
        if page_number < 1 or page_number > page_count:
            return "There is no page " + str(page_number) + ". Pages run from 1 to " + str(page_count) + "."
        lines = build_page_lines(job_input, page_number)
        text_lines = []
        for line_index in range(len(lines)):
            text_lines.append("L" + str(line_index + 1) + ": " + describe_line(lines[line_index], job_input["findings"]))
        return "\n".join(text_lines)

    @server.tool()
    def propose_redaction(page_number: int, line_number: int, exact_text: str, category: str,
                          reason: str) -> dict[str, Any]:
        """Proposes redacting one value. Copy exact_text word for word from the line.

        Call it once per value. category must be one of: person_name, employer_name,
        medical_remark, cheque_number, address, date_of_birth, national_id, account_number,
        phone_number, email_address, card_number.
        """
        # A rejection is returned, not raised: MCP hides raised error messages, and the
        # agent needs to read what went wrong so it can try again. The typed dict return
        # makes MCP send the result both as JSON text for the model and as structured data.
        if category not in CATEGORIES_THE_AGENT_CAN_PROPOSE:
            return {"accepted": False,
                    "message": "Unknown category '" + category + "'. Use one of: "
                               + ", ".join(CATEGORIES_THE_AGENT_CAN_PROPOSE) + "."}
        if page_number < 1 or page_number > page_count:
            return {"accepted": False, "message": "There is no page " + str(page_number) + "."}

        lines = build_page_lines(job_input, page_number)
        if line_number < 1 or line_number > len(lines):
            return {"accepted": False,
                    "message": "Page " + str(page_number) + " has lines L1 to L" + str(len(lines)) + "."}

        line = lines[line_number - 1]
        matched_words = find_words_in_line(line, exact_text)
        if len(matched_words) == 0:
            return {"accepted": False,
                    "message": "'" + exact_text + "' is not on line L" + str(line_number)
                               + ". Copy whole words from the line, which reads: "
                               + describe_line(line, job_input["findings"])}

        boxes = []
        texts = []
        for word in matched_words:
            boxes.append(word["box"])
            texts.append(word["text"])
        finding = {
            "page": page_number,
            "box": union_of_boxes(boxes),
            "category": category,
            "text": " ".join(texts),
            "detector": "page_analyst",
            "confidence": PAGE_ANALYST_CONFIDENCE,
            "reason": reason,
        }
        return {"accepted": True, "message": "Recorded: '" + finding["text"] + "' as " + category + ".",
                "finding": finding}

    return server


def read_output_rows(output_pdf_path):
    """OCRs every page of the output and groups the OCR text boxes into rows, in PDF points.

    Returns {page_number: [{"text": "IBFT to | 10,500.00", "box": [...]}, ...]}.
    """
    pdf_document = pypdfium2.PdfDocument(output_pdf_path)
    pixels_to_points = POINTS_PER_INCH / RENDER_DOTS_PER_INCH
    rows_by_page = {}
    for page_index in range(len(pdf_document)):
        page_number = page_index + 1
        page_image = pdf_document[page_index].render(scale=RENDER_DOTS_PER_INCH / POINTS_PER_INCH).to_pil()
        # OCR boxes are treated like words, so the same line grouping as the original can be used.
        text_boxes = []
        for ocr_line in read_text_lines_with_ocr(page_image.convert("RGB")):
            box_in_points = []
            for coordinate in ocr_line["box"]:
                box_in_points.append(round(coordinate * pixels_to_points, 2))
            text_boxes.append({"page": page_number, "text": ocr_line["text"], "box": box_in_points})

        rows = []
        for line in group_words_into_lines(text_boxes):
            texts = []
            boxes = []
            for text_box in line["words"]:
                texts.append(text_box["text"])
                boxes.append(text_box["box"])
            # Separate OCR boxes on one row are usually separate columns, hence " | ".
            rows.append({"text": " | ".join(texts), "box": union_of_boxes(boxes)})
        rows_by_page[page_number] = rows
    pdf_document.close()
    return rows_by_page


def build_attacker_server(output_pdf_path):
    # The Attacker's server is given the output file and nothing else: no original words, no
    # findings, no list of what was redacted. It must find leaks the way an outsider would.
    rows_by_page = read_output_rows(output_pdf_path)
    page_count = len(rows_by_page)
    server = MCPServer("blackout-attacker", log_level="WARNING")

    @server.tool()
    def read_output_page_text(page_number: int) -> str:
        """Returns the readable text of one page of the redacted file as numbered lines (L1, L2, ...).

        The text comes from OCR of the page image. Separate text blocks on a line are joined
        by ' | '. Redacted values are covered by black boxes, so they do not appear.
        """
        if page_number < 1 or page_number > page_count:
            return "There is no page " + str(page_number) + ". Pages run from 1 to " + str(page_count) + "."
        rows = rows_by_page[page_number]
        if len(rows) == 0:
            return "No text is readable on page " + str(page_number) + "."
        text_lines = []
        for row_index in range(len(rows)):
            text_lines.append("L" + str(row_index + 1) + ": " + rows[row_index]["text"])
        return "\n".join(text_lines)

    @server.tool()
    def report_leak(page_number: int, line_number: int, exact_text: str, category: str,
                    reason: str) -> dict[str, Any]:
        """Reports one private item that is still readable. Copy exact_text word for word from the line.

        Call it once per item. category must be one of: person_name, employer_name,
        medical_remark, cheque_number, address, date_of_birth, national_id, account_number,
        phone_number, email_address, card_number.
        """
        if category not in CATEGORIES_THE_AGENT_CAN_PROPOSE:
            return {"accepted": False,
                    "message": "Unknown category '" + category + "'. Use one of: "
                               + ", ".join(CATEGORIES_THE_AGENT_CAN_PROPOSE) + "."}
        if page_number < 1 or page_number > page_count:
            return {"accepted": False, "message": "There is no page " + str(page_number) + "."}
        rows = rows_by_page[page_number]
        if line_number < 1 or line_number > len(rows):
            return {"accepted": False,
                    "message": "Page " + str(page_number) + " has lines L1 to L" + str(len(rows)) + "."}

        row = rows[line_number - 1]
        wanted_text = normalise_for_matching(exact_text)
        # OCR rows are plain strings without word boxes, so the check is on the text alone.
        if wanted_text == "" or wanted_text not in normalise_for_matching(row["text"]):
            return {"accepted": False,
                    "message": "'" + exact_text + "' is not on line L" + str(line_number)
                               + ". Copy words from the line, which reads: " + row["text"]}

        # The box is the whole row; code later finds the exact words in the original.
        finding = {
            "page": page_number,
            "row_box": row["box"],
            "category": category,
            "text": exact_text,
            "detector": "attacker",
            "confidence": PAGE_ANALYST_CONFIDENCE,
            "reason": reason,
        }
        return {"accepted": True, "message": "Reported: '" + exact_text + "' as " + category + ".",
                "finding": finding}

    return server


if __name__ == "__main__":
    argument_parser = argparse.ArgumentParser(description="MCP server with one agent's tools.")
    argument_parser.add_argument("--role", required=True, choices=["page_analyst", "attacker"])
    argument_parser.add_argument("--job-folder", help="for the page_analyst role")
    argument_parser.add_argument("--output-pdf", help="for the attacker role")
    arguments = argument_parser.parse_args()

    if arguments.role == "page_analyst":
        build_page_analyst_server(arguments.job_folder).run("stdio")
    else:
        build_attacker_server(arguments.output_pdf).run("stdio")
