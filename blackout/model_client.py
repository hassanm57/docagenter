"""Sends chat requests to the local llama.cpp server, which speaks the OpenAI API format.

Settings come from environment variables, or from a .env file in the project folder:
    MODEL_BASE_URL   for example http://<gpu-pc-address>:8000/v1
    MODEL_NAME       the model id the server reports at /v1/models
    MODEL_API_KEY    optional; sent only when set
    MODEL_MODE       live    always ask the server, and save the answer
                     cached  reuse a saved answer when one exists, otherwise ask and save
                     replay  only use saved answers; fail when one is missing

Saved answers live in data/model_cache, which is never committed because requests
contain document text and images.

Run this file directly to check that the server works:
    uv run python -m blackout.model_client
"""

import base64
import hashlib
import io
import json
import os
import time
import urllib.error
import urllib.request

from dotenv import load_dotenv

from blackout.tracing import get_tracing_client

PROJECT_FOLDER = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CACHE_FOLDER = os.path.join(PROJECT_FOLDER, "data", "model_cache")
ALLOWED_MODEL_MODES = ["live", "cached", "replay"]
REQUEST_TIMEOUT_SECONDS = 180


def read_model_settings():
    # Values already set in the environment win over the .env file.
    load_dotenv(os.path.join(PROJECT_FOLDER, ".env"))

    model_settings = {
        "base_url": os.environ.get("MODEL_BASE_URL", "").rstrip("/"),
        "model_name": os.environ.get("MODEL_NAME", ""),
        "api_key": os.environ.get("MODEL_API_KEY", ""),
        "mode": os.environ.get("MODEL_MODE", "cached"),
    }

    if model_settings["mode"] not in ALLOWED_MODEL_MODES:
        raise ValueError("MODEL_MODE must be one of " + ", ".join(ALLOWED_MODEL_MODES))
    if model_settings["mode"] != "replay":
        if model_settings["base_url"] == "" or model_settings["model_name"] == "":
            raise ValueError("Set MODEL_BASE_URL and MODEL_NAME in .env, or use MODEL_MODE=replay")

    return model_settings


def build_image_content(pil_image):
    # PNG keeps small text sharp, which matters more here than file size.
    image_buffer = io.BytesIO()
    pil_image.convert("RGB").save(image_buffer, format="PNG")
    image_base64 = base64.b64encode(image_buffer.getvalue()).decode("ascii")

    return {"type": "image_url", "image_url": {"url": "data:image/png;base64," + image_base64}}


def build_text_content(text):
    return {"type": "text", "text": text}


def calculate_request_key(request_body):
    # Sorting the keys makes the same request always produce the same key.
    request_text = json.dumps(request_body, sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(request_text.encode("utf-8")).hexdigest()


def read_saved_answer(request_key):
    cache_path = os.path.join(CACHE_FOLDER, request_key + ".json")
    if not os.path.exists(cache_path):
        return None
    with open(cache_path, encoding="utf-8") as cache_file:
        return json.load(cache_file)


def save_answer(request_key, response_data):
    os.makedirs(CACHE_FOLDER, exist_ok=True)
    cache_path = os.path.join(CACHE_FOLDER, request_key + ".json")

    # Writing to a temporary file first means a crash never leaves half an answer behind.
    temporary_path = cache_path + ".partial"
    with open(temporary_path, "w", encoding="utf-8") as cache_file:
        json.dump(response_data, cache_file, ensure_ascii=False)
    os.replace(temporary_path, cache_path)


def post_to_server(model_settings, request_body):
    request_headers = {"Content-Type": "application/json"}
    if model_settings["api_key"] != "":
        request_headers["Authorization"] = "Bearer " + model_settings["api_key"]

    http_request = urllib.request.Request(
        model_settings["base_url"] + "/chat/completions",
        data=json.dumps(request_body).encode("utf-8"),
        headers=request_headers,
    )

    try:
        with urllib.request.urlopen(http_request, timeout=REQUEST_TIMEOUT_SECONDS) as http_response:
            return json.loads(http_response.read().decode("utf-8"))
    except urllib.error.HTTPError as http_error:
        # The server explains what it rejected in the body, which is the useful part.
        error_body = http_error.read().decode("utf-8", errors="replace")
        raise RuntimeError("Model server returned HTTP " + str(http_error.code) + ": " + error_body[:500])


def send_chat_request(messages, tools=None, response_schema=None, max_tokens=1024):
    """Returns the assistant message, the token usage and how the answer was obtained."""
    model_settings = read_model_settings()

    request_body = {
        "model": model_settings["model_name"],
        "messages": messages,
        # Temperature 0 makes answers repeatable, which is what makes caching and evaluation honest.
        "temperature": 0,
        "max_tokens": max_tokens,
    }
    if tools is not None:
        request_body["tools"] = tools
    if response_schema is not None:
        request_body["response_format"] = {
            "type": "json_schema",
            "json_schema": {"name": "answer", "schema": response_schema},
        }

    # The model name is left out of the key so replay works without knowing the server's file path.
    key_parts = dict(request_body)
    del key_parts["model"]
    request_key = calculate_request_key(key_parts)

    # Only the file name is traced: the folder path on the GPU PC says nothing useful.
    model_file_name = model_settings["model_name"].replace("\\", "/").split("/")[-1]
    # In real trace mode the mask removes the messages and the answer before anything is sent;
    # the token counts and timings stay.
    with get_tracing_client().start_as_current_observation(
            name="model call", as_type="generation", model=model_file_name,
            model_parameters={"temperature": 0, "max_tokens": max_tokens},
            input=messages) as generation:
        response_data = None
        answer_source = "server"
        if model_settings["mode"] == "cached" or model_settings["mode"] == "replay":
            response_data = read_saved_answer(request_key)
            if response_data is not None:
                answer_source = "cache"

        if response_data is None:
            if model_settings["mode"] == "replay":
                raise RuntimeError("Replay mode has no saved answer for this request (key " + request_key + ")")

            start_time = time.time()
            response_data = post_to_server(model_settings, request_body)
            response_data["seconds_taken"] = round(time.time() - start_time, 2)
            save_answer(request_key, response_data)

        usage = response_data.get("usage", {})
        generation.update(
            output=response_data["choices"][0]["message"],
            usage_details={"input": usage.get("prompt_tokens", 0), "output": usage.get("completion_tokens", 0)},
            metadata={"answer_source": answer_source, "seconds_taken": response_data.get("seconds_taken", 0)},
        )

    return {
        "message": response_data["choices"][0]["message"],
        "usage": usage,
        "seconds_taken": response_data.get("seconds_taken", 0),
        "answer_source": answer_source,
        "request_key": request_key,
    }


def check_server():
    """Checks the three things the pipeline depends on: tool calls, images, and images sent after a tool call."""
    from PIL import Image, ImageDraw

    test_page = Image.new("RGB", (800, 300), "white")
    drawing = ImageDraw.Draw(test_page)
    drawing.text((40, 60), "Account holder: Sara Ahmed (SPECIMEN)", fill="black", font_size=36)
    drawing.text((40, 160), "Account number: 0012 3456 7890", fill="black", font_size=36)

    crop_tool = {
        "type": "function",
        "function": {
            "name": "crop_page",
            "description": "Returns a zoomed image of one area of the page.",
            "parameters": {
                "type": "object",
                "properties": {"area": {"type": "string", "enum": ["top half", "bottom half"]}},
                "required": ["area"],
            },
        },
    }

    print("1. Tool call")
    # The first step uses no image, so tool calling can be checked even on a text-only model.
    messages = [
        {
            "role": "user",
            "content": "A bank statement page is open. Zoom into its bottom half with the crop_page tool.",
        }
    ]
    first_answer = send_chat_request(messages, tools=[crop_tool], max_tokens=400)
    tool_calls = first_answer["message"].get("tool_calls")
    if not tool_calls:
        print("   FAILED: no tool call. Model said: " + str(first_answer["message"].get("content")))
        return
    print("   OK: " + tool_calls[0]["function"]["name"] + " " + tool_calls[0]["function"]["arguments"]
          + " (" + str(first_answer["seconds_taken"]) + " s, " + first_answer["answer_source"] + ")")

    print("2. Image sent back after the tool call")
    # Tool results can only hold text on this server, so the crop follows as a user message.
    bottom_half = test_page.crop((0, 150, 800, 300)).resize((1600, 300))
    messages.append(first_answer["message"])
    messages.append({"role": "tool", "tool_call_id": tool_calls[0]["id"], "content": "The crop is in the next message."})
    messages.append({
        "role": "user",
        "content": [build_image_content(bottom_half), build_text_content("What number is written in this crop?")],
    })
    try:
        second_answer = send_chat_request(messages, max_tokens=400)
    except RuntimeError as server_error:
        print("   FAILED: " + str(server_error))
        print("   The server must run a vision model with its mmproj file for the pipeline to work.")
        return
    answer_text = str(second_answer["message"].get("content"))
    digits_only = ""
    for character in answer_text:
        if character.isdigit():
            digits_only = digits_only + character
    if "001234567890" in digits_only:
        print("   OK: the model read the crop (" + str(second_answer["seconds_taken"]) + " s, "
              + second_answer["answer_source"] + ")")
    else:
        print("   FAILED: expected the account number. Model said: " + answer_text)


if __name__ == "__main__":
    check_server()
