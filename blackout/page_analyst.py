"""The Page Analyst: the first agent. It reads each page through MCP tools and proposes
redactions the rules missed, such as names inside transactions.

Every tool-using agent runs the same loop:
    1. send the conversation and the list of tools to the model
    2. if the model asks for tools, run each one on the MCP server and add the results
    3. repeat until the model answers without asking for a tool, or the turn budget runs out

The model only proposes. Code decides what happens to a proposal: the tool checks that the
words really are on the page, and the policy later decides redact, keep or review.

Every model request goes through model_client, so with MODEL_MODE=cached a run can be
replayed exactly: the same page gives the same requests, which hit the saved answers.
"""

import asyncio
import json
import os
import sys

from mcp import Client, StdioServerParameters

from blackout.model_client import send_chat_request

PROJECT_FOLDER = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# A budget stops a confused model from looping forever; one page rarely needs more.
MAX_MODEL_TURNS_PER_PAGE = 15
MAX_TOKENS_PER_TURN = 4096

# For now the policy is written out here. In a later step it moves into a Skill file that
# is loaded for the document type and region.
SYSTEM_PROMPT = """You are the Page Analyst in a document privacy system. A bank statement is being \
prepared for an external auditor. The auditor checks the money, not the people.

Rules have already redacted the obvious values; they appear as [redacted category]. Your job is to \
find private information the rules missed because it depends on context.

Redact:
- the name of every private person: account holders, relatives, people sending or receiving money, \
bank staff such as a relationship manager (category person_name)
- the employer that pays a salary (employer_name)
- anything that reveals health, such as a clinic, hospital or pharmacy name (medical_remark)
- cheque numbers (cheque_number)
- any address, ID number, account number, phone number or email of a person that is still visible

Keep, because the auditor needs them or they reveal nothing about a person:
- amounts, balances, dates, transaction types such as "IBFT to" or "POS purchase"
- ordinary shops, restaurants and utility companies
- the bank's own name, branch and contact details

How to work:
1. Call read_page_text for the page.
2. Call propose_redaction once for each value, copying exact_text word for word from its line. \
You may call it several times in one reply. Propose only the private words, not the words around them: \
in "Transfer to my uncle Bilal Shah" propose only "Bilal Shah".
3. If a proposal is rejected, read the message and try again.
4. When you are done, reply with one short sentence and no tool calls."""


def convert_mcp_tools_to_openai_format(mcp_tools):
    # MCP and the OpenAI chat format describe tools the same way, just with different wrappers.
    openai_tools = []
    for mcp_tool in mcp_tools:
        openai_tools.append({
            "type": "function",
            "function": {
                "name": mcp_tool.name,
                "description": mcp_tool.description,
                "parameters": mcp_tool.input_schema,
            },
        })
    return openai_tools


def read_tool_result_text(tool_result):
    texts = []
    for content_block in tool_result.content:
        if content_block.type == "text":
            texts.append(content_block.text)
    return "\n".join(texts)


async def run_one_tool_call(mcp_client, tool_call, offered_tool_names):
    """Runs one tool the model asked for. Returns the text for the model and the structured result."""
    tool_name = tool_call["function"]["name"]
    if tool_name not in offered_tool_names:
        return "There is no tool named '" + tool_name + "'. Use: " + ", ".join(offered_tool_names) + ".", None

    try:
        arguments = json.loads(tool_call["function"]["arguments"])
    except json.JSONDecodeError:
        return "The arguments were not valid JSON. Send them again as a JSON object.", None

    tool_result = await mcp_client.call_tool(tool_name, arguments)
    return read_tool_result_text(tool_result), tool_result.structured_content


async def analyse_page(mcp_client, openai_tools, page_number):
    """Runs the agent loop for one page. Returns its accepted findings and a log of every step."""
    offered_tool_names = []
    for openai_tool in openai_tools:
        offered_tool_names.append(openai_tool["function"]["name"])

    messages = [
        {"role": "system", "content": SYSTEM_PROMPT},
        {"role": "user", "content": "Analyse page " + str(page_number) + "."},
    ]
    accepted_findings = []
    steps = []
    # Small models sometimes resend a call that just failed, word for word, until the budget
    # runs out. Remembering rejected calls lets the loop stop that and tell the model to move on.
    rejected_call_texts = []

    for turn_number in range(1, MAX_MODEL_TURNS_PER_PAGE + 1):
        answer = send_chat_request(messages, tools=openai_tools, max_tokens=MAX_TOKENS_PER_TURN)
        assistant_message = answer["message"]
        tool_calls = assistant_message.get("tool_calls") or []
        # The log keeps tool names and outcomes, not document text, so it is safe to print or trace.
        step = {"turn": turn_number, "tool_calls": [], "seconds": answer["seconds_taken"],
                "answer_source": answer["answer_source"]}
        steps.append(step)

        # Only the reply and its tool calls go back into the conversation. The model's
        # private reasoning, if the server returns any, is left out to keep the context short.
        reply_to_keep = {"role": "assistant", "content": assistant_message.get("content") or ""}
        if len(tool_calls) > 0:
            reply_to_keep["tool_calls"] = tool_calls
        messages.append(reply_to_keep)

        if len(tool_calls) == 0:
            return {"page": page_number, "findings": accepted_findings, "steps": steps, "finished": True,
                    "summary": reply_to_keep["content"]}

        for tool_call in tool_calls:
            call_text = tool_call["function"]["name"] + " " + tool_call["function"]["arguments"]
            if call_text in rejected_call_texts:
                step["tool_calls"].append(tool_call["function"]["name"] + ":repeat_blocked")
                messages.append({"role": "tool", "tool_call_id": tool_call["id"],
                                 "content": "You already sent this exact call and it was rejected. Do not repeat it. "
                                            "Change it, or move on to the next value."})
                continue

            result_text, structured_result = await run_one_tool_call(mcp_client, tool_call, offered_tool_names)
            outcome = "done"
            if tool_call["function"]["name"] == "propose_redaction":
                outcome = "rejected"
                if structured_result is not None and structured_result.get("accepted") is True:
                    accepted_findings.append(structured_result["finding"])
                    outcome = "accepted"
                else:
                    rejected_call_texts.append(call_text)
            step["tool_calls"].append(tool_call["function"]["name"] + ":" + outcome)
            # Each result is tied to the call it answers by its id.
            messages.append({"role": "tool", "tool_call_id": tool_call["id"], "content": result_text})

    # Running out of turns is reported, not hidden: the findings so far still count.
    return {"page": page_number, "findings": accepted_findings, "steps": steps, "finished": False,
            "summary": "stopped after " + str(MAX_MODEL_TURNS_PER_PAGE) + " turns"}


async def analyse_document(job_folder, page_count):
    # The same Python that runs the pipeline starts the server, so it uses the same packages.
    server_parameters = StdioServerParameters(
        command=sys.executable,
        args=["-m", "blackout.mcp_server", "--job-folder", job_folder],
        cwd=PROJECT_FOLDER,
    )
    page_results = []
    async with Client(server_parameters) as mcp_client:
        # The model is offered exactly the tools the server lists, so the server alone
        # decides what the agent can do.
        tool_listing = await mcp_client.list_tools()
        openai_tools = convert_mcp_tools_to_openai_format(tool_listing.tools)
        for page_number in range(1, page_count + 1):
            page_results.append(await analyse_page(mcp_client, openai_tools, page_number))
    return page_results


def run_page_analyst(job_folder, page_count):
    """Plain entry point for code that is not async, such as a LangGraph node."""
    return asyncio.run(analyse_document(job_folder, page_count))
