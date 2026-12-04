"""The MCP server that gives the Page Analyst its tools, and nothing more.

MCP (Model Context Protocol) is a standard way to hand tools to a model. This server runs
as its own process and talks to the agent over stdin and stdout. The agent can only act
through the two tools below: it can read page text and propose a redaction. It cannot
remove a redaction, write a file or release a document, because no tool does that.

The server is a separate process, so it cannot share Python objects with the pipeline.
The pipeline writes the job into a folder first:
    <job folder>/page_analyst_input.json
        {"pages": [{"page_number": 1, "words": [...]}], "findings": [...rule findings...]}

The agent starts this server itself; it is not run by hand:
    python -m blackout.mcp_server --job-folder data/jobs/statement_1000
"""

import argparse
import json
import os
from typing import Any

from mcp.server.mcpserver import MCPServer

from blackout.detectors import group_words_into_lines, split_line_into_segments, union_of_boxes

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


def build_server(job_folder):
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


if __name__ == "__main__":
    argument_parser = argparse.ArgumentParser(description="MCP server with the Page Analyst's tools.")
    argument_parser.add_argument("--job-folder", required=True)
    arguments = argument_parser.parse_args()
    build_server(arguments.job_folder).run("stdio")
