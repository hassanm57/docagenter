import asyncio
import json

from mcp import Client

import blackout.agents as agents
from blackout.agent_graph import combine_findings_node
from blackout.mcp_server import build_page_analyst_server
from tests.test_mcp_server import write_job


def make_tool_call(call_id, tool_name, arguments):
    return {"id": call_id, "type": "function", "function": {"name": tool_name, "arguments": json.dumps(arguments)}}


def make_answer(content, tool_calls):
    message = {"role": "assistant", "content": content}
    if len(tool_calls) > 0:
        message["tool_calls"] = tool_calls
    return {"message": message, "seconds_taken": 0, "answer_source": "test"}


class ScriptedModel:
    """Plays the model: returns prepared answers in order and keeps every request it received."""

    def __init__(self, answers):
        self.answers = answers
        self.received_messages = []

    def send_chat_request(self, messages, tools=None, response_schema=None, max_tokens=1024):
        # A copy, because the agent keeps adding to the same list after this call.
        self.received_messages.append(list(messages))
        return self.answers[len(self.received_messages) - 1]


def run_agent_on_test_page(tmp_path, monkeypatch, scripted_model):
    write_job(tmp_path)
    monkeypatch.setattr(agents, "send_chat_request", scripted_model.send_chat_request)

    async def run_in_process():
        async with Client(build_page_analyst_server(tmp_path)) as mcp_client:
            tool_listing = await mcp_client.list_tools()
            openai_tools = agents.convert_mcp_tools_to_openai_format(tool_listing.tools)
            return await agents.run_agent_loop(mcp_client, openai_tools, agents.PAGE_ANALYST_PROMPT,
                                               "Analyse page 1.", "propose_redaction", 1)
    return asyncio.run(run_in_process())


def test_agent_reads_proposes_recovers_from_a_rejection_and_stops(tmp_path, monkeypatch):
    scripted_model = ScriptedModel([
        make_answer("", [make_tool_call("call_1", "read_page_text", {"page_number": 1})]),
        # The first proposal names the wrong line and must be rejected.
        make_answer("", [make_tool_call("call_2", "propose_redaction",
                                        {"page_number": 1, "line_number": 1, "exact_text": "Muzhir Raashid",
                                         "category": "person_name", "reason": "transfer recipient"})]),
        make_answer("", [make_tool_call("call_3", "propose_redaction",
                                        {"page_number": 1, "line_number": 2, "exact_text": "Muzhir Raashid",
                                         "category": "person_name", "reason": "transfer recipient"})]),
        make_answer("Done.", []),
    ])

    page_result = run_agent_on_test_page(tmp_path, monkeypatch, scripted_model)

    assert page_result["finished"] is True
    assert len(page_result["steps"]) == 4
    # Only the accepted proposal becomes a finding.
    assert len(page_result["findings"]) == 1
    assert page_result["findings"][0]["text"] == "Muzhir Raashid,"
    # The model saw the page text after its first call, tied to that call's id.
    second_request = scripted_model.received_messages[1]
    assert second_request[-1]["role"] == "tool"
    assert second_request[-1]["tool_call_id"] == "call_1"
    assert "IBFT to Muzhir Raashid," in second_request[-1]["content"]
    # And it saw why its wrong proposal was rejected.
    assert "is not on line L1" in scripted_model.received_messages[2][-1]["content"]


def test_unknown_tool_is_answered_instead_of_crashing(tmp_path, monkeypatch):
    scripted_model = ScriptedModel([
        make_answer("", [make_tool_call("call_1", "delete_redaction", {"finding": 1})]),
        make_answer("Done.", []),
    ])

    page_result = run_agent_on_test_page(tmp_path, monkeypatch, scripted_model)

    assert page_result["findings"] == []
    assert "There is no tool named 'delete_redaction'" in scripted_model.received_messages[1][-1]["content"]


def test_a_rejected_call_sent_again_is_blocked_and_the_model_told_to_move_on(tmp_path, monkeypatch):
    wrong_proposal = {"page_number": 1, "line_number": 1, "exact_text": "Muzhir Raashid",
                      "category": "person_name", "reason": "wrong line"}
    scripted_model = ScriptedModel([
        make_answer("", [make_tool_call("call_1", "propose_redaction", wrong_proposal)]),
        make_answer("", [make_tool_call("call_2", "propose_redaction", wrong_proposal)]),
        make_answer("Done.", []),
    ])

    page_result = run_agent_on_test_page(tmp_path, monkeypatch, scripted_model)

    assert page_result["steps"][0]["tool_calls"] == ["propose_redaction:rejected"]
    assert page_result["steps"][1]["tool_calls"] == ["propose_redaction:repeat_blocked"]
    assert "Do not repeat it" in scripted_model.received_messages[2][-1]["content"]


def test_agent_stops_at_the_turn_budget(tmp_path, monkeypatch):
    # A model that never stops asking for the page.
    endless_answers = []
    for turn_index in range(agents.MAX_MODEL_TURNS_PER_PAGE):
        endless_answers.append(make_answer("", [make_tool_call("call_" + str(turn_index), "read_page_text",
                                                               {"page_number": 1})]))
    scripted_model = ScriptedModel(endless_answers)

    page_result = run_agent_on_test_page(tmp_path, monkeypatch, scripted_model)

    assert page_result["finished"] is False
    assert len(page_result["steps"]) == agents.MAX_MODEL_TURNS_PER_PAGE


def test_combining_keeps_every_rule_finding_and_repeats_agent_names():
    def word(text, left, top):
        return {"page": 1, "text": text, "box": [left, top, left + 30, top + 10]}
    pages = [{"page_number": 1, "words": [word("Muzhir", 50, 100), word("Raashid", 85, 100),
                                         word("Muzhir", 50, 200), word("Raashid", 85, 200)]}]
    rule_finding = {"page": 1, "box": [300, 300, 400, 310], "category": "national_id", "text": "21667-9178491-3",
                    "detectors": ["pattern:cnic"], "confidence": 0.99, "reason": "pattern"}
    agent_finding = {"page": 1, "box": [50, 100, 115, 110], "category": "person_name", "text": "Muzhir Raashid",
                     "detector": "page_analyst", "confidence": 0.7, "reason": "transfer recipient"}

    combined = combine_findings_node({"pages": pages, "rule_findings": [rule_finding],
                                      "agent_findings": [agent_finding]})["findings"]

    texts_and_tops = []
    for finding in combined:
        texts_and_tops.append((finding["text"], finding["box"][1]))
    assert ("21667-9178491-3", 300) in texts_and_tops
    assert ("Muzhir Raashid", 100) in texts_and_tops
    # The second mention, which the agent never proposed, is found by the repeat search.
    assert ("Muzhir Raashid", 200) in texts_and_tops
