"""Downloads the public datasets used to evaluate Blackout.

Run from the project folder:
    uv run --python 3.12 --no-project python -u evaluation/download_datasets.py

MIDV-2020: scans of made-up identity documents with labelled fields and faces.
    Licence CC BY-SA 2.5. Face images come from Generated Photos (https://generated.photos/).
Gretel finance PII: made-up financial text with labelled sensitive spans.
    Licence Apache-2.0.
"""

import hashlib
import os
import tarfile
import urllib.request

PROJECT_FOLDER = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA_FOLDER = os.path.join(PROJECT_FOLDER, "data")
BYTES_PER_MEGABYTE = 1024 * 1024

MIDV_FOLDER_ADDRESS = "ftp://smartengines.com/midv-2020/dataset/"

# The text fields are labelled on the clean templates, not on the scans, so both are needed.
# Add "photo.tar" (phone photos) when it is needed.
MIDV_ARCHIVES_TO_DOWNLOAD = ["templates.tar", "scan_upright.tar"]

# The checksums are written here instead of being read from the server on every run.
# FTP is not encrypted, so a changed file must not be able to bring its own matching checksum.
MIDV_EXPECTED_MD5 = {
    "templates.tar": "5bf6bd22df4808d4c8df9500e01f4f0a",
    "scan_upright.tar": "f6e0aeb6981a89aa2dfc717575fcea28",
    "photo.tar": "e716b2044a0af872cb21c9dc2f51d752",
}

# The address names one exact version, so later changes to the dataset cannot move our scores.
GRETEL_FOLDER_ADDRESS = (
    "https://huggingface.co/datasets/gretelai/synthetic_pii_finance_multilingual"
    "/resolve/7b844d16738527a04264f50214cb426a4cea0897/data/"
)
GRETEL_EXPECTED_SHA256 = {
    "English_test-00000-of-00001.parquet": "c02b06d3c5b7c375525136d6f74acc52ab8fc07fa863d0aa50734910ec0ef2ad",
    "English_train-00000-of-00001.parquet": "2858af81ec59d8528f81059facb099ac33e6b47caf2501da3eac113bccfee9c7",
}


def calculate_file_checksum(file_path, checksum_type):
    checksum = hashlib.new(checksum_type)

    with open(file_path, "rb") as file_to_check:
        # Some files are too large to hold in memory at once.
        while True:
            file_chunk = file_to_check.read(BYTES_PER_MEGABYTE)
            if len(file_chunk) == 0:
                break
            checksum.update(file_chunk)

    return checksum.hexdigest()


def download_file(file_address, destination_path):
    downloaded_bytes = 0
    next_progress_report_bytes = 100 * BYTES_PER_MEGABYTE

    with urllib.request.urlopen(file_address, timeout=120) as server_response:
        with open(destination_path, "wb") as destination_file:
            while True:
                file_chunk = server_response.read(BYTES_PER_MEGABYTE)
                if len(file_chunk) == 0:
                    break
                destination_file.write(file_chunk)
                downloaded_bytes = downloaded_bytes + len(file_chunk)

                if downloaded_bytes >= next_progress_report_bytes:
                    print("  " + str(downloaded_bytes // BYTES_PER_MEGABYTE) + " MB downloaded")
                    next_progress_report_bytes = next_progress_report_bytes + 100 * BYTES_PER_MEGABYTE


def download_and_check_file(file_address, destination_path, checksum_type, expected_checksum):
    if os.path.exists(destination_path):
        print("Already downloaded: " + destination_path)
        path_to_check = destination_path
    else:
        print("Downloading: " + file_address)
        # An interrupted download must never look like a finished file.
        path_to_check = destination_path + ".partial"
        download_file(file_address, path_to_check)

    actual_checksum = calculate_file_checksum(path_to_check, checksum_type)
    if actual_checksum != expected_checksum:
        raise RuntimeError(
            "Checksum does not match for " + path_to_check
            + ". Expected " + expected_checksum + " but got " + actual_checksum
        )

    if path_to_check != destination_path:
        os.replace(path_to_check, destination_path)
    print("Checksum is correct: " + os.path.basename(destination_path))


def extract_images_and_annotations(archive_path, destination_folder):
    image_count = 0
    annotation_count = 0

    with tarfile.open(archive_path) as archive:
        for archive_member in archive:
            if not archive_member.isfile():
                continue

            # Only pictures and labels are needed. Anything else from a public server stays packed.
            lowercase_name = archive_member.name.lower()
            is_image = lowercase_name.endswith(".jpg")
            is_annotation = lowercase_name.endswith(".json")
            if not is_image and not is_annotation:
                continue

            # The "data" filter refuses entries that try to write outside the destination folder.
            archive.extract(archive_member, destination_folder, filter="data")

            if is_image:
                image_count = image_count + 1
            else:
                annotation_count = annotation_count + 1

    print("Extracted " + str(image_count) + " images and " + str(annotation_count) + " annotation files")


def download_midv_dataset():
    midv_folder = os.path.join(DATA_FOLDER, "midv2020")
    os.makedirs(midv_folder, exist_ok=True)

    for archive_name in MIDV_ARCHIVES_TO_DOWNLOAD:
        archive_path = os.path.join(midv_folder, archive_name)
        download_and_check_file(
            MIDV_FOLDER_ADDRESS + archive_name, archive_path, "md5", MIDV_EXPECTED_MD5[archive_name]
        )

        # Each archive has its own folder because they all use the same file names inside.
        extraction_folder = os.path.join(midv_folder, archive_name.replace(".tar", ""))
        extract_images_and_annotations(archive_path, extraction_folder)


def download_gretel_dataset():
    gretel_folder = os.path.join(DATA_FOLDER, "gretel_finance_pii")
    os.makedirs(gretel_folder, exist_ok=True)

    for file_name in GRETEL_EXPECTED_SHA256:
        destination_path = os.path.join(gretel_folder, file_name)
        download_and_check_file(
            GRETEL_FOLDER_ADDRESS + file_name, destination_path, "sha256", GRETEL_EXPECTED_SHA256[file_name]
        )


if __name__ == "__main__":
    # The small dataset goes first so a network problem shows up quickly.
    download_gretel_dataset()
    download_midv_dataset()
    print("Done. Datasets are in " + DATA_FOLDER)
