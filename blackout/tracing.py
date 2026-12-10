"""Langfuse tracing: one trace per document job, with the privacy rule enforced in code.

A trace is a tree of timed steps, called observations, that Langfuse shows on a timeline:
    blackout-job                  the whole document            (chain)
      decompose, redact, ...      one per graph node            (span)
        page_analyst page 1       one agent working on a page   (agent)
          model call              one request to the model      (generation, with token counts)
          propose_redaction       one MCP tool call             (tool)

The privacy rule is an allow-list, not a search for secrets. Masking by looking for private
data would fail exactly when the detectors fail, which is when it matters most. So:
    TRACE_MODE=real       (default) every attribute is removed before it leaves this process,
                          unless its key is on the lists below. Prompts, model answers and tool
                          results never leave; names, counts, timings and IDs do.
    TRACE_MODE=synthetic  everything is recorded, for debugging generated test documents.

A new metadata field is therefore private until someone adds its name to SAFE_METADATA_NAMES.

Settings come from .env: LANGFUSE_BASE_URL, LANGFUSE_PUBLIC_KEY, LANGFUSE_SECRET_KEY and
TRACE_MODE. Without the keys, tracing is switched off and every call here does nothing.

Run this file directly for the canary check: it sends a trace holding a unique fake value,
reads the stored trace back from Langfuse, and fails if the value is anywhere in it:
    uv run python -m blackout.tracing
"""

import hashlib
import os
import subprocess
import sys
import time

from dotenv import load_dotenv
from langfuse import Langfuse, is_default_export_span
from langfuse.types import MaskOtelSpansResult, OtelSpanPatch

PROJECT_FOLDER = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ALLOWED_TRACE_MODES = ["real", "synthetic"]

# Attributes the SDK fills with values our code chose: types, model settings, token counts,
# the trace name, tags and IDs. Input, output and status messages are deliberately missing.
SAFE_ATTRIBUTE_KEYS = [
    "langfuse.internal.is_app_root",
    "langfuse.internal.as_root",
    "langfuse.observation.type",
    "langfuse.observation.level",
    "langfuse.observation.model.name",
    "langfuse.observation.model.parameters",
    "langfuse.observation.usage_details",
    "langfuse.observation.cost_details",
    "langfuse.observation.completion_start_time",
    "langfuse.trace.name",
    "langfuse.trace.tags",
    "langfuse.environment",
    "langfuse.release",
    "langfuse.version",
    "session.id",
]
METADATA_KEY_PREFIXES = ["langfuse.observation.metadata.", "langfuse.trace.metadata."]
# Metadata names whose values are always counts, timings, IDs or our own fixed words.
SAFE_METADATA_NAMES = [
    # Trace context.
    "git_commit", "policy_name", "model_mode", "trace_mode",
    # Graph nodes.
    "page_count", "rule_findings", "agent_findings", "findings", "findings_by_category", "hold_reasons",
    "redactions", "leaks", "attack_round", "attacker_reports", "reports_fixed", "unmatched_reports",
    "status", "error_type",
    # Agents, model calls and tools.
    "agent_name", "page_number", "prompt_version", "turns", "finished", "accepted", "rejected",
    "turn_number", "answer_source", "seconds_taken", "tool_name", "outcome",
]

# Built once per process, because the SDK keeps one exporter and background thread per client.
tracing_client = None


def read_trace_mode():
    load_dotenv(os.path.join(PROJECT_FOLDER, ".env"))
    trace_mode = os.environ.get("TRACE_MODE", "real")
    if trace_mode not in ALLOWED_TRACE_MODES:
        raise ValueError("TRACE_MODE must be one of " + ", ".join(ALLOWED_TRACE_MODES))
    return trace_mode


def is_safe_attribute_key(attribute_key):
    if attribute_key in SAFE_ATTRIBUTE_KEYS:
        return True
    for prefix in METADATA_KEY_PREFIXES:
        if attribute_key.startswith(prefix):
            metadata_name = attribute_key[len(prefix):]
            return metadata_name in SAFE_METADATA_NAMES
    return False


def remove_unsafe_attributes(*, params):
    """The SDK's mask_otel_spans hook: runs on every batch just before it is sent."""
    span_patches = {}
    for span_identifier, span_data in params.spans.items():
        unsafe_keys = []
        for attribute_key in span_data.attributes:
            if not is_safe_attribute_key(attribute_key):
                unsafe_keys.append(attribute_key)
        if len(unsafe_keys) > 0:
            span_patches[span_identifier] = OtelSpanPatch(delete_attributes=tuple(unsafe_keys))
    return MaskOtelSpansResult(span_patches=span_patches)


def should_export_span_in_real_mode(span):
    # When code fails inside a step, OpenTelemetry stores the error message as a span event,
    # and the message can quote document text. Events cannot be masked, so such spans are
    # dropped. The job trace itself survives: run_traced_job records only the error's type.
    if len(span.events) > 0:
        return False
    if span.status is not None and span.status.description:
        return False
    return is_default_export_span(span)


def build_tracing_client(trace_mode, public_key, secret_key, base_url, span_exporter=None):
    """Builds a client. Tests pass their own span_exporter to see exactly what would be sent."""
    if trace_mode == "real":
        return Langfuse(public_key=public_key, secret_key=secret_key, base_url=base_url,
                        mask_otel_spans=remove_unsafe_attributes,
                        should_export_span=should_export_span_in_real_mode,
                        span_exporter=span_exporter)
    return Langfuse(public_key=public_key, secret_key=secret_key, base_url=base_url, span_exporter=span_exporter)


def get_tracing_client():
    global tracing_client
    if tracing_client is not None:
        return tracing_client

    trace_mode = read_trace_mode()
    public_key = os.environ.get("LANGFUSE_PUBLIC_KEY", "")
    secret_key = os.environ.get("LANGFUSE_SECRET_KEY", "")
    base_url = os.environ.get("LANGFUSE_BASE_URL", "")
    # Tests set BLACKOUT_TRACING=off so they never send traces to a running server. The SDK's
    # own LANGFUSE_TRACING_ENABLED is not used, because it would also switch off the test clients.
    tracing_switched_on = os.environ.get("BLACKOUT_TRACING", "on") != "off"

    if public_key == "" or secret_key == "" or base_url == "" or not tracing_switched_on:
        # A disabled client accepts every call and sends nothing, so callers need no checks.
        tracing_client = Langfuse(public_key="disabled", secret_key="disabled", tracing_enabled=False)
    else:
        tracing_client = build_tracing_client(trace_mode, public_key, secret_key, base_url)
    return tracing_client


def read_git_commit():
    # The commit ties a trace to the exact code that produced it.
    try:
        completed = subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=PROJECT_FOLDER,
                                   capture_output=True, text=True, timeout=5)
    except OSError:
        return "unknown"
    if completed.returncode != 0:
        return "unknown"
    return completed.stdout.strip()


def calculate_prompt_version(prompt_text):
    # A short hash changes whenever the prompt changes, so traces show which wording ran.
    return hashlib.sha256(prompt_text.encode("utf-8")).hexdigest()[:8]


def send_canary_trace():
    """Sends one trace whose input, output and error all hold a unique fake value.

    Afterwards, search Langfuse for the printed value. In real mode it must not be found.
    """
    client = get_tracing_client()
    canary_value = "CANARY-" + hashlib.sha256(str(time.time()).encode("utf-8")).hexdigest()[:12].upper()

    with client.start_as_current_observation(name="canary-check", as_type="chain",
                                             input={"document_text": canary_value}) as job_span:
        with client.start_as_current_observation(name="model call", as_type="generation", model="canary-model",
                                                 input=[{"role": "user", "content": canary_value}],
                                                 output={"content": canary_value},
                                                 metadata={"answer_source": "server", "free_text": canary_value}):
            pass
        try:
            with client.start_as_current_observation(name="failing step"):
                raise RuntimeError("the model echoed " + canary_value)
        except RuntimeError:
            pass
        job_span.update(output={"summary": canary_value}, metadata={"status": "released"})
        trace_id = job_span.trace_id
    client.flush()
    return canary_value, trace_id


# Every field group the Langfuse v4 API can return, so the search covers the whole stored trace.
ALL_OBSERVATION_FIELDS = "core,basic,time,io,metadata,model,usage,prompt,metrics,trace_context"
CANARY_WAIT_SECONDS = 60


def read_stored_trace_text(trace_id):
    """Polls Langfuse until the trace has been stored, then returns all of it as text."""
    client = get_tracing_client()
    waited_seconds = 0
    while waited_seconds < CANARY_WAIT_SECONDS:
        # Langfuse stores events through a queue, so a new trace takes a few seconds to appear.
        stored_page = client.api.observations.get_many(trace_id=trace_id, fields=ALL_OBSERVATION_FIELDS)
        if len(stored_page.data) > 0:
            return str(stored_page)
        time.sleep(2)
        waited_seconds = waited_seconds + 2
    return None


if __name__ == "__main__":
    print("Trace mode: " + read_trace_mode())
    canary_value, trace_id = send_canary_trace()
    print("Sent trace " + trace_id + " holding " + canary_value)

    stored_text = read_stored_trace_text(trace_id)
    if stored_text is None:
        print("FAILED: the trace did not reach Langfuse within " + str(CANARY_WAIT_SECONDS) + " seconds")
        sys.exit(1)
    if canary_value in stored_text:
        if read_trace_mode() == "real":
            print("FAILED: the canary value was found in Langfuse")
            sys.exit(1)
        print("Found the canary value, as expected in synthetic mode")
    else:
        print("PASSED: the trace arrived and the canary value is nowhere in it")
