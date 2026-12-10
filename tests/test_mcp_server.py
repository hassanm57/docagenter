import asyncio
import json
import os

from mcp import Client

from blackout.mcp_server import JOB_INPUT_FILE_NAME, build_attacker_server, build_page_analyst_server


def make_word(text, left, top):
    # About 6 points per character, like 10-point Helvetica.
    return {"page": 1, "text": text, "box": [left, top, left + 6 * len(text), top + 10]}


def write_job(job_folder):
    words = [
        make_word("Account", 50, 100), make_word("holder:", 100, 100), make_word("Omeir", 150, 100),
        make_word("Fidvi", 185, 100),
        make_word("IBFT", 50, 130), make_word("to", 80, 130), make_word("Muzhir", 95, 130),
        make_word("Raashid,", 135, 130),
        # Far to the right, so it is a separate column.
        make_word("10,500.00", 400, 130),
    ]
    rule_findings = [{"page": 1, "box": [150, 100, 215, 110], "category": "person_name", "text": "Omeir Fidvi"}]
    with open(os.path.join(job_folder, JOB_INPUT_FILE_NAME), "w", encoding="utf-8") as job_file:
        json.dump({"pages": [{"page_number": 1, "words": words}], "findings": rule_findings}, job_file)


def call_tool(job_folder, tool_name, arguments):
    async def call_in_process():
        async with Client(build_page_analyst_server(job_folder)) as mcp_client:
            return await mcp_client.call_tool(tool_name, arguments)
    return asyncio.run(call_in_process())


def test_page_text_hides_existing_redactions_and_marks_columns(tmp_path):
    write_job(tmp_path)

    result = call_tool(tmp_path, "read_page_text", {"page_number": 1})

    assert result.content[0].text == ("L1: Account holder: [redacted person_name]\n"
                                      "L2: IBFT to Muzhir Raashid, | 10,500.00")


def test_proposal_with_exact_words_is_recorded_with_their_box(tmp_path):
    write_job(tmp_path)

    result = call_tool(tmp_path, "propose_redaction", {"page_number": 1, "line_number": 2,
                                                       "exact_text": "Muzhir Raashid", "category": "person_name",
                                                       "reason": "a private person receiving a transfer"})

    proposal = result.structured_content
    assert proposal["accepted"] is True
    # The comma is ignored when matching, but the box covers both whole words.
    assert proposal["finding"]["text"] == "Muzhir Raashid,"
    assert proposal["finding"]["box"] == [95, 130, 183, 140]
    assert proposal["finding"]["detector"] == "page_analyst"


def test_full_stop_after_the_last_word_does_not_block_a_match(tmp_path):
    write_job(tmp_path)

    # The line ends "Raashid," and the proposal adds a full stop; only letters and digits count.
    result = call_tool(tmp_path, "propose_redaction", {"page_number": 1, "line_number": 2,
                                                       "exact_text": "Muzhir Raashid.", "category": "person_name",
                                                       "reason": "punctuation differs"})

    assert result.structured_content["accepted"] is True


def test_text_not_on_the_line_is_rejected_with_the_line_shown(tmp_path):
    write_job(tmp_path)

    result = call_tool(tmp_path, "propose_redaction", {"page_number": 1, "line_number": 1,
                                                       "exact_text": "Muzhir Raashid", "category": "person_name",
                                                       "reason": "wrong line"})

    assert result.structured_content["accepted"] is False
    # Showing the real line lets the agent correct itself on the next try.
    assert "Account holder: [redacted person_name]" in result.structured_content["message"]


def make_output_pdf(pdf_path):
    from reportlab.lib.pagesizes import A4
    from reportlab.pdfgen import canvas
    pdf_canvas = canvas.Canvas(pdf_path, pagesize=A4)
    pdf_canvas.setFont("Helvetica", 14)
    pdf_canvas.drawString(72, A4[1] - 100, "Salary credit Indus Valley Logistics")
    pdf_canvas.drawString(72, A4[1] - 140, "Closing balance 84,500.00")
    pdf_canvas.showPage()
    pdf_canvas.save()


def call_attacker_tool(pdf_path, tool_name, arguments):
    async def call_in_process():
        async with Client(build_attacker_server(pdf_path)) as mcp_client:
            return await mcp_client.call_tool(tool_name, arguments)
    return asyncio.run(call_in_process())


def test_attacker_reads_the_output_with_its_own_ocr(tmp_path):
    pdf_path = os.path.join(tmp_path, "output.pdf")
    make_output_pdf(pdf_path)

    result = call_attacker_tool(pdf_path, "read_output_page_text", {"page_number": 1})

    page_text = result.content[0].text
    assert page_text.startswith("L1: ")
    assert "Indus Valley Logistics" in page_text
    assert "L2: Closing balance 84,500.00" in page_text


def test_attacker_report_is_accepted_only_when_the_text_is_on_the_line(tmp_path):
    pdf_path = os.path.join(tmp_path, "output.pdf")
    make_output_pdf(pdf_path)

    accepted = call_attacker_tool(pdf_path, "report_leak", {"page_number": 1, "line_number": 1,
                                                            "exact_text": "Indus Valley Logistics",
                                                            "category": "employer_name", "reason": "pays the salary"})
    rejected = call_attacker_tool(pdf_path, "report_leak", {"page_number": 1, "line_number": 2,
                                                            "exact_text": "Indus Valley Logistics",
                                                            "category": "employer_name", "reason": "wrong line"})

    assert accepted.structured_content["accepted"] is True
    assert accepted.structured_content["finding"]["detector"] == "attacker"
    assert rejected.structured_content["accepted"] is False


def test_unknown_category_is_rejected(tmp_path):
    write_job(tmp_path)

    result = call_tool(tmp_path, "propose_redaction", {"page_number": 1, "line_number": 2,
                                                       "exact_text": "Muzhir", "category": "secret_stuff",
                                                       "reason": "made-up category"})

    assert result.structured_content["accepted"] is False
    assert "person_name" in result.structured_content["message"]
