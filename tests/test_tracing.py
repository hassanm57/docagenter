from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

from blackout.tracing import build_tracing_client, is_safe_attribute_key

CANARY_VALUE = "CANARY-SARA-AHMED-0012345"


def send_job_holding_canary(trace_mode, public_key):
    # Each test uses its own public key, because the SDK shares one exporter per key.
    span_exporter = InMemorySpanExporter()
    client = build_tracing_client(trace_mode, public_key, "sk-lf-test", "http://127.0.0.1:9", span_exporter)

    with client.start_as_current_observation(name="blackout-job", as_type="chain",
                                             input={"document_text": CANARY_VALUE}) as job_span:
        with client.start_as_current_observation(name="model call", as_type="generation", model="test-model",
                                                 input=[{"role": "user", "content": CANARY_VALUE}],
                                                 output={"content": CANARY_VALUE},
                                                 usage_details={"input": 10, "output": 2},
                                                 metadata={"page_number": 1, "free_text": CANARY_VALUE}):
            pass
        try:
            with client.start_as_current_observation(name="failing step"):
                raise RuntimeError("the model echoed " + CANARY_VALUE)
        except RuntimeError:
            pass
        job_span.update(output={"summary": CANARY_VALUE}, metadata={"status": "released"})
    client.flush()
    return span_exporter.get_finished_spans()


def collect_exported_text(spans):
    exported_parts = []
    for span in spans:
        exported_parts.append(span.name)
        for attribute_key in span.attributes:
            exported_parts.append(attribute_key + "=" + str(span.attributes[attribute_key]))
        for event in span.events:
            exported_parts.append(str(event.attributes))
        if span.status is not None and span.status.description:
            exported_parts.append(span.status.description)
    return "\n".join(exported_parts)


def test_real_mode_sends_no_document_content():
    spans = send_job_holding_canary("real", "pk-lf-test-real")
    exported_text = collect_exported_text(spans)

    # Without this check, a client that sent nothing at all would pass.
    assert "blackout-job" in exported_text
    assert CANARY_VALUE not in exported_text


def test_real_mode_keeps_counts_names_and_token_use():
    spans = send_job_holding_canary("real", "pk-lf-test-real-kept")
    spans_by_name = {}
    for span in spans:
        spans_by_name[span.name] = span

    model_attributes = spans_by_name["model call"].attributes
    assert model_attributes["langfuse.observation.metadata.page_number"] == "1"
    assert model_attributes["langfuse.observation.usage_details"] == '{"input": 10, "output": 2}'
    assert "langfuse.observation.metadata.free_text" not in model_attributes
    assert spans_by_name["blackout-job"].attributes["langfuse.observation.metadata.status"] == '"released"'
    # The step that failed carries error text in an event, so it is not sent at all.
    assert "failing step" not in spans_by_name


def test_synthetic_mode_records_everything():
    spans = send_job_holding_canary("synthetic", "pk-lf-test-synthetic")

    assert CANARY_VALUE in collect_exported_text(spans)


def test_only_listed_keys_are_safe():
    assert is_safe_attribute_key("langfuse.observation.metadata.turns")
    assert is_safe_attribute_key("langfuse.trace.metadata.git_commit")
    assert not is_safe_attribute_key("langfuse.observation.input")
    assert not is_safe_attribute_key("langfuse.observation.metadata.reason")
    assert not is_safe_attribute_key("some.other.library.attribute")
