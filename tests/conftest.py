import os

# Tests must never send traces to a Langfuse server that happens to be running.
os.environ["BLACKOUT_TRACING"] = "off"
