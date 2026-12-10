"""Runs the pipeline over a generated set and writes a scored report.

Adds the two metrics that need the redacted file, measured against ground truth:
    document leakage  share of documents where any true sensitive value can still be read
    utility           share of utility questions whose answer can still be read

"Can still be read" means found in the output's text layer or by OCR, as the leak scan
reads it. Items that are not text (QR codes, faces) or are shorter than four characters
cannot be checked this way; they are counted separately as untested.

Run from the project folder, as a module so that the blackout package can be imported:
    uv run python -m evaluation.run_evaluation --split smoke --run-name rules_only

With --use-agent, every document is one Langfuse trace, grouped in a session named after the
run. Generated documents hold only fake data, so traces record everything by default
(--trace-mode synthetic); real documents must never be run with that setting.
"""

import argparse
import json
import os
import time

from blackout.agent_graph import run_agent_pipeline
from blackout.pipeline import sanitize_document
from blackout.verify import MINIMUM_VALUE_LENGTH, find_value_in_text, normalise_text
from evaluation.score import (
    DEFAULT_SENSITIVE_CATEGORIES,
    build_metric,
    print_report,
    read_json_lines,
    score_dataset,
)

PROJECT_FOLDER = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA_FOLDER = os.path.join(PROJECT_FOLDER, "data")
RUNS_FOLDER = os.path.join(DATA_FOLDER, "runs")

# These items are not printed text, so OCR cannot tell whether they survived.
CATEGORIES_NOT_TESTABLE_AS_TEXT = ["qr_code", "face", "face_photo", "signature"]


def join_all_text_views(text_views):
    all_text = ""
    for page_views in text_views:
        for method_name in page_views:
            all_text = all_text + " " + page_views[method_name]
    return all_text


def check_document_leakage(ground_truth_record, output_text):
    leaked_categories = []
    tested_count = 0
    untested_count = 0
    for item in ground_truth_record["items"]:
        if item["category"] not in DEFAULT_SENSITIVE_CATEGORIES:
            continue
        if item["category"] in CATEGORIES_NOT_TESTABLE_AS_TEXT or len(normalise_text(item["text"])) < MINIMUM_VALUE_LENGTH:
            untested_count = untested_count + 1
            continue
        tested_count = tested_count + 1
        if find_value_in_text(item["text"], output_text) is not None:
            leaked_categories.append(item["category"])
    return leaked_categories, tested_count, untested_count


def check_utility(ground_truth_record, output_text):
    answered_count = 0
    normalised_output = normalise_text(output_text)
    for question in ground_truth_record.get("utility_questions", []):
        if normalise_text(question["answer"]) in normalised_output:
            answered_count = answered_count + 1
    return answered_count, len(ground_truth_record.get("utility_questions", []))


def run_evaluation(split_name, run_name, policy_name, use_agent):
    ground_truth_path = os.path.join(DATA_FOLDER, "ground_truth", "generated_" + split_name + ".jsonl")
    ground_truth_records = read_json_lines(ground_truth_path)
    run_folder = os.path.join(RUNS_FOLDER, run_name)
    os.makedirs(run_folder, exist_ok=True)

    prediction_records = []
    status_counts = {"released": 0, "held": 0, "rejected": 0}
    leaked_document_count = 0
    leaked_item_count = 0
    tested_item_count = 0
    untested_item_count = 0
    leaks_by_category = {}
    answered_question_count = 0
    question_count = 0
    leak_scan_flag_count = 0
    total_seconds = 0.0
    page_count = 0
    agent_turn_count = 0
    unfinished_agent_page_count = 0
    attack_round_count = 0
    documents_attacker_found_something = 0
    documents_attacker_ended_clean = 0

    for document_index in range(len(ground_truth_records)):
        ground_truth_record = ground_truth_records[document_index]
        input_path = os.path.join(DATA_FOLDER, ground_truth_record["pdf_path"])
        output_path = os.path.join(run_folder, os.path.basename(input_path))

        start_time = time.time()
        # Both versions are scored by the same code below, so their numbers compare fairly.
        if use_agent:
            job_result = run_agent_pipeline(input_path, output_path, policy_name,
                                            session_id="evaluation-" + split_name + "-" + run_name)
        else:
            job_result = sanitize_document(input_path, output_path, policy_name)
        total_seconds = total_seconds + (time.time() - start_time)
        for page_result in job_result.get("agent_pages", []):
            agent_turn_count = agent_turn_count + len(page_result["steps"])
            if not page_result["finished"]:
                print("    agent ran out of turns on page " + str(page_result["page"]) + ": "
                      + json.dumps(page_result["steps"]))
            if not page_result["finished"]:
                unfinished_agent_page_count = unfinished_agent_page_count + 1
        attack_history = job_result.get("attack_history", [])
        attack_round_count = attack_round_count + len(attack_history)
        if len(attack_history) > 0:
            if attack_history[0]["reports"] > 0:
                documents_attacker_found_something = documents_attacker_found_something + 1
            # The last attack reading nothing means the loop fixed everything the Attacker saw.
            if attack_history[-1]["reports"] == 0:
                documents_attacker_ended_clean = documents_attacker_ended_clean + 1
        page_count = page_count + len(ground_truth_record["pages"])

        status_counts[job_result["status"]] = status_counts[job_result["status"]] + 1
        leak_scan_flag_count = leak_scan_flag_count + len(job_result["leaks"])
        prediction_records.append({"document_id": ground_truth_record["document_id"],
                                   "redactions": job_result["redactions"]})

        output_text = join_all_text_views(job_result["text_views"])
        leaked_categories, tested_count, untested_count = check_document_leakage(ground_truth_record, output_text)
        tested_item_count = tested_item_count + tested_count
        untested_item_count = untested_item_count + untested_count
        leaked_item_count = leaked_item_count + len(leaked_categories)
        if len(leaked_categories) > 0:
            leaked_document_count = leaked_document_count + 1
        for category in leaked_categories:
            leaks_by_category[category] = leaks_by_category.get(category, 0) + 1

        answered_count, asked_count = check_utility(ground_truth_record, output_text)
        answered_question_count = answered_question_count + answered_count
        question_count = question_count + asked_count

        print("  " + str(document_index + 1) + "/" + str(len(ground_truth_records)) + " "
              + ground_truth_record["document_id"] + ": " + job_result["status"]
              + ", " + str(len(leaked_categories)) + " true values readable")

    # Predictions are saved so the same run can be scored again without rerunning the pipeline.
    with open(os.path.join(run_folder, "predictions.jsonl"), "w", encoding="utf-8") as predictions_file:
        for prediction_record in prediction_records:
            predictions_file.write(json.dumps(prediction_record) + "\n")

    report = score_dataset(ground_truth_records, prediction_records, DEFAULT_SENSITIVE_CATEGORIES)
    document_count = len(ground_truth_records)
    report["metrics"].append(build_metric("document_leakage", leaked_document_count, document_count))
    report["metrics"].append(build_metric("item_leakage", leaked_item_count, tested_item_count))
    report["metrics"].append(build_metric("utility", answered_question_count, question_count))
    # Leakage is always reported beside the review rate: sending everything to a person
    # would otherwise look perfect.
    report["metrics"].append(build_metric("human_review_rate", status_counts["held"], document_count))
    report["run_name"] = run_name
    report["split"] = split_name
    report["policy"] = policy_name
    report["status_counts"] = status_counts
    report["untested_items"] = untested_item_count
    report["leak_scan_flags"] = leak_scan_flag_count
    report["readable_values_by_category"] = leaks_by_category
    report["seconds_per_page"] = round(total_seconds / page_count, 2)
    report["use_agent"] = use_agent
    report["agent_turns"] = agent_turn_count
    # Pages where the agent ran out of turns; its findings so far still count.
    report["unfinished_agent_pages"] = unfinished_agent_page_count
    report["attack_rounds"] = attack_round_count
    report["documents_attacker_found_something"] = documents_attacker_found_something
    report["documents_attacker_ended_clean"] = documents_attacker_ended_clean

    with open(os.path.join(run_folder, "report.json"), "w", encoding="utf-8") as report_file:
        json.dump(report, report_file, indent=2)
    return report


if __name__ == "__main__":
    argument_parser = argparse.ArgumentParser(description="Run the pipeline over a generated set and score it.")
    argument_parser.add_argument("--split", default="smoke", help="smoke or development")
    argument_parser.add_argument("--run-name", required=True, help="folder name under data/runs")
    argument_parser.add_argument("--policy", default="external_auditor")
    argument_parser.add_argument("--use-agent", action="store_true", help="run the LangGraph graph with the Page Analyst")
    argument_parser.add_argument("--trace-mode", default="synthetic", choices=["real", "synthetic"],
                                 help="synthetic records prompts and answers; use real to test the mask")
    arguments = argument_parser.parse_args()
    # Set before the first trace is started, because the tracing client reads it once.
    os.environ["TRACE_MODE"] = arguments.trace_mode

    finished_report = run_evaluation(arguments.split, arguments.run_name, arguments.policy, arguments.use_agent)
    print("")
    print_report(finished_report)
    print("")
    print("Statuses: " + json.dumps(finished_report["status_counts"]))
    print("Leak scan flags: " + str(finished_report["leak_scan_flags"]))
    print("Untested items (QR codes, faces, very short values): " + str(finished_report["untested_items"]))
    print("Readable true values by category: " + json.dumps(finished_report["readable_values_by_category"]))
    print("Seconds per page: " + str(finished_report["seconds_per_page"]))
    if finished_report["use_agent"]:
        print("Agent turns: " + str(finished_report["agent_turns"]) + ", pages where the agent ran out of turns: "
              + str(finished_report["unfinished_agent_pages"]))
        print("Attack rounds: " + str(finished_report["attack_rounds"])
              + ", documents where the first attack read something: "
              + str(finished_report["documents_attacker_found_something"])
              + ", documents where the last attack read nothing: "
              + str(finished_report["documents_attacker_ended_clean"]))
