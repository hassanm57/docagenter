"""Builds ground truth for the MIDV-2020 upright scans.

The scans only label the face and the four corners of the document. The text, photo and
signature boxes, with their true values, are labelled on the clean templates instead.
This script moves every template box onto its scan using the document corners, then
checks the result against the face box that the scan does label.

Run from the project folder, after evaluation/download_datasets.py:
    uv run python evaluation/convert_midv2020.py
"""

import json
import os

import cv2
import numpy
from PIL import Image, ImageDraw

PROJECT_FOLDER = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA_FOLDER = os.path.join(PROJECT_FOLDER, "data")
MIDV_FOLDER = os.path.join(DATA_FOLDER, "midv2020")
GROUND_TRUTH_FOLDER = os.path.join(DATA_FOLDER, "ground_truth")
OUTPUT_FILE_PATH = os.path.join(GROUND_TRUTH_FOLDER, "midv2020_scan_upright.jsonl")
PREVIEW_FOLDER = os.path.join(GROUND_TRUTH_FOLDER, "midv2020_previews")

# Below this overlap the mapped face misses the labelled face, so the whole document is suspect.
MINIMUM_FACE_OVERLAP = 0.5

# Every field name in the dataset is listed, so a new or misspelled one stops the script
# instead of silently dropping a sensitive field from the ground truth.
CATEGORY_BY_FIELD_NAME = {
    "name": "person_name",
    "name_eng": "person_name",
    "surname": "person_name",
    "surname_eng": "person_name",
    "surname_second": "person_name",
    "patronymic": "person_name",
    "birth_date": "date_of_birth",
    "birth_date_2": "date_of_birth",
    "birth_date_22": "date_of_birth",
    "id_number": "national_id",
    "number": "document_number",
    "number2": "document_number",
    "number3": "document_number",
    "mrz_line0": "machine_readable_zone",
    "mrz_line1": "machine_readable_zone",
    "photo": "face_photo",
    "face": "face",
    "signature": "signature",
    "birth_place": "place_of_birth",
    "birth_place_eng": "place_of_birth",
    "birth_place_line0": "place_of_birth",
    "birth_place_line1": "place_of_birth",
    "birth_place_line2": "place_of_birth",
    "birth_country": "place_of_birth",
    "residence_line0": "address",
    "residence_line1": "address",
    "issue_date": "document_date",
    "expiry_date": "document_date",
    "expiry_date_2": "document_date",
    "expiry_date2": "document_date",
    "gender": "gender",
    "nationality": "nationality",
    "nationality/nationality_eng": "nationality",
    "height": "physical_description",
    "authority": "issuing_authority",
    "authority_eng": "issuing_authority",
    "authority_line0": "issuing_authority",
    "authority_line1": "issuing_authority",
    "issue_place": "issuing_authority",
    "type": "document_code",
    "code": "document_code",
    "name_code": "document_code",
}


def read_annotation_file(annotation_path):
    with open(annotation_path, encoding="utf-8") as annotation_file:
        annotation_data = json.load(annotation_file)

    regions_by_image_name = {}
    for image_entry in annotation_data["_via_img_metadata"].values():
        regions_by_image_name[image_entry["filename"]] = image_entry["regions"]
    return regions_by_image_name


def find_region(regions, wanted_field_name):
    for region in regions:
        if region["region_attributes"]["field_name"] == wanted_field_name:
            return region
    return None


def map_rectangle_to_scan(rectangle_shape, template_to_scan_transform):
    left = rectangle_shape["x"]
    top = rectangle_shape["y"]
    right = left + rectangle_shape["width"]
    bottom = top + rectangle_shape["height"]

    # OpenCV expects an array of points shaped (number of points, 1, 2).
    template_corners = numpy.array(
        [[[left, top]], [[right, top]], [[right, bottom]], [[left, bottom]]], dtype=numpy.float32
    )
    scan_corners = cv2.perspectiveTransform(template_corners, template_to_scan_transform)

    polygon = []
    for corner in scan_corners:
        polygon.append([int(round(float(corner[0][0]))), int(round(float(corner[0][1])))])
    return polygon


def bounding_box_of_polygon(polygon):
    left = polygon[0][0]
    top = polygon[0][1]
    right = polygon[0][0]
    bottom = polygon[0][1]

    for point in polygon:
        if point[0] < left:
            left = point[0]
        if point[0] > right:
            right = point[0]
        if point[1] < top:
            top = point[1]
        if point[1] > bottom:
            bottom = point[1]

    return [left, top, right, bottom]


def calculate_box_overlap(first_box, second_box):
    overlap_left = max(first_box[0], second_box[0])
    overlap_top = max(first_box[1], second_box[1])
    overlap_right = min(first_box[2], second_box[2])
    overlap_bottom = min(first_box[3], second_box[3])

    if overlap_right <= overlap_left or overlap_bottom <= overlap_top:
        return 0.0

    overlap_area = (overlap_right - overlap_left) * (overlap_bottom - overlap_top)
    first_area = (first_box[2] - first_box[0]) * (first_box[3] - first_box[1])
    second_area = (second_box[2] - second_box[0]) * (second_box[3] - second_box[1])
    # Intersection over union: 1.0 means the boxes are identical.
    return overlap_area / (first_area + second_area - overlap_area)


def build_document_record(document_code, image_name, template_regions, scan_regions):
    template_image_path = os.path.join(MIDV_FOLDER, "templates", "images", document_code, image_name)
    scan_image_path = os.path.join(MIDV_FOLDER, "scan_upright", "images", document_code, image_name)

    # Opening an image only reads its header, so this is fast.
    template_width, template_height = Image.open(template_image_path).size
    scan_width, scan_height = Image.open(scan_image_path).size

    document_corner_region = find_region(scan_regions, "doc_quad")
    corner_shape = document_corner_region["shape_attributes"]
    scan_corner_list = []
    for point_index in range(4):
        scan_corner_list.append([corner_shape["all_points_x"][point_index], corner_shape["all_points_y"][point_index]])

    # The scan corners are listed top-left, top-right, bottom-right, bottom-left,
    # which matches the corners of the template image in the same order.
    template_corners = numpy.array(
        [[0, 0], [template_width, 0], [template_width, template_height], [0, template_height]],
        dtype=numpy.float32,
    )
    scan_corners = numpy.array(scan_corner_list, dtype=numpy.float32)
    template_to_scan_transform = cv2.getPerspectiveTransform(template_corners, scan_corners)

    items = []
    mapped_face_box = None
    for region in template_regions:
        field_name = region["region_attributes"]["field_name"]
        if field_name == "":
            # One tiny unnamed box in the dataset carries no value and no meaning.
            continue
        if field_name not in CATEGORY_BY_FIELD_NAME:
            raise ValueError("Unknown field name '" + field_name + "' in " + document_code + "/" + image_name)

        polygon = map_rectangle_to_scan(region["shape_attributes"], template_to_scan_transform)
        box = bounding_box_of_polygon(polygon)
        if field_name == "face":
            mapped_face_box = box

        items.append({
            "category": CATEGORY_BY_FIELD_NAME[field_name],
            "field_name": field_name,
            "text": region["region_attributes"].get("value", ""),
            "box": box,
            "polygon": polygon,
        })

    labelled_face_shape = find_region(scan_regions, "face")["shape_attributes"]
    labelled_face_box = [
        labelled_face_shape["x"],
        labelled_face_shape["y"],
        labelled_face_shape["x"] + labelled_face_shape["width"],
        labelled_face_shape["y"] + labelled_face_shape["height"],
    ]
    face_overlap = calculate_box_overlap(mapped_face_box, labelled_face_box)

    return {
        "document_id": "midv2020/scan_upright/" + document_code + "/" + image_name.replace(".jpg", ""),
        "dataset": "midv2020",
        "document_type": document_code,
        "image_path": os.path.relpath(scan_image_path, DATA_FOLDER).replace("\\", "/"),
        "width": scan_width,
        "height": scan_height,
        "face_alignment_overlap": round(face_overlap, 3),
        "items": items,
    }


def draw_preview(document_record, preview_path):
    scan_image = Image.open(os.path.join(DATA_FOLDER, document_record["image_path"])).convert("RGB")
    drawing = ImageDraw.Draw(scan_image)

    for item in document_record["items"]:
        outline_points = []
        for point in item["polygon"]:
            outline_points.append((point[0], point[1]))
        drawing.polygon(outline_points, outline="red", width=3)
        drawing.text((item["box"][0], item["box"][1] - 14), item["category"], fill="red")

    # Crop to the document, because a scan page is mostly empty paper.
    all_item_corners = []
    for item in document_record["items"]:
        all_item_corners.append([item["box"][0], item["box"][1]])
        all_item_corners.append([item["box"][2], item["box"][3]])
    area_with_labels = bounding_box_of_polygon(all_item_corners)

    margin_in_pixels = 60
    crop_left = max(0, area_with_labels[0] - margin_in_pixels)
    crop_top = max(0, area_with_labels[1] - margin_in_pixels)
    crop_right = min(scan_image.width, area_with_labels[2] + margin_in_pixels)
    crop_bottom = min(scan_image.height, area_with_labels[3] + margin_in_pixels)
    scan_image.crop((crop_left, crop_top, crop_right, crop_bottom)).save(preview_path, quality=85)


def convert_all_scans():
    os.makedirs(GROUND_TRUTH_FOLDER, exist_ok=True)
    os.makedirs(PREVIEW_FOLDER, exist_ok=True)

    template_annotation_folder = os.path.join(MIDV_FOLDER, "templates", "annotations")
    scan_annotation_folder = os.path.join(MIDV_FOLDER, "scan_upright", "annotations")

    document_count = 0
    poorly_aligned_documents = []
    lowest_overlap = 1.0
    overlap_total = 0.0

    with open(OUTPUT_FILE_PATH, "w", encoding="utf-8") as output_file:
        for annotation_file_name in sorted(os.listdir(template_annotation_folder)):
            document_code = annotation_file_name.replace(".json", "")
            template_regions_by_image = read_annotation_file(os.path.join(template_annotation_folder, annotation_file_name))
            scan_regions_by_image = read_annotation_file(os.path.join(scan_annotation_folder, annotation_file_name))

            for image_name in sorted(template_regions_by_image):
                document_record = build_document_record(
                    document_code, image_name, template_regions_by_image[image_name], scan_regions_by_image[image_name]
                )
                output_file.write(json.dumps(document_record, ensure_ascii=False) + "\n")

                overlap = document_record["face_alignment_overlap"]
                overlap_total = overlap_total + overlap
                if overlap < lowest_overlap:
                    lowest_overlap = overlap
                if overlap < MINIMUM_FACE_OVERLAP:
                    poorly_aligned_documents.append(document_record["document_id"])

                # One preview per document type is enough to check the mapping by eye.
                if image_name == "00.jpg":
                    draw_preview(document_record, os.path.join(PREVIEW_FOLDER, document_code + ".jpg"))

                document_count = document_count + 1

    print("Wrote " + str(document_count) + " documents to " + OUTPUT_FILE_PATH)
    print("Face alignment overlap: average " + str(round(overlap_total / document_count, 3))
          + ", lowest " + str(round(lowest_overlap, 3)))
    print("Documents below " + str(MINIMUM_FACE_OVERLAP) + ": " + str(len(poorly_aligned_documents)))
    for document_id in poorly_aligned_documents:
        print("  " + document_id)


if __name__ == "__main__":
    convert_all_scans()
