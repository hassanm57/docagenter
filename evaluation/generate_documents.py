"""Generates made-up Pakistani bank statements with exact ground truth.

Every piece of text is drawn at a known position, so the ground truth records the exact
box, category and value of everything on the page, sensitive or not. Utility questions
record what a reader should still be able to answer after redaction.

All people, numbers and companies are invented, and every page is stamped SPECIMEN.

Run from the project folder:
    uv run python evaluation/generate_documents.py
"""

import json
import os
import random

import pypdfium2
from faker import Faker
from PIL import ImageDraw
from reportlab.graphics import renderPDF
from reportlab.graphics.barcode import qr
from reportlab.graphics.shapes import Drawing
from reportlab.lib.pagesizes import A4
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfgen import canvas

PROJECT_FOLDER = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA_FOLDER = os.path.join(PROJECT_FOLDER, "data")
GENERATED_FOLDER = os.path.join(DATA_FOLDER, "generated")
GROUND_TRUTH_FOLDER = os.path.join(DATA_FOLDER, "ground_truth")

# Each split starts from its own seed, so adding documents to one split never changes another.
SPLITS = {
    "smoke": {"first_seed": 1000, "document_count": 10},
    "development": {"first_seed": 2000, "document_count": 40},
}

PAGE_WIDTH, PAGE_HEIGHT = A4
LEFT_MARGIN = 40
RIGHT_EDGE = PAGE_WIDTH - 40
PREVIEW_DOTS_PER_INCH = 150

# A made-up bank code, so no generated IBAN can belong to a real bank.
BANK_CODE = "SPCB"
BANK_NAME = "SPECIMEN BANK LIMITED"

LANDLINE_AREA_CODE_BY_CITY = {"Islamabad": "51", "Rawalpindi": "51", "Lahore": "42", "Karachi": "21", "Peshawar": "91"}
CITIES_WITH_AREAS = {
    "Islamabad": ["G-9/2", "F-10/4", "I-8/3", "E-11/1", "G-13/4"],
    "Lahore": ["Model Town", "Johar Town", "DHA Phase 5", "Gulberg III", "Iqbal Town"],
    "Karachi": ["Gulshan-e-Iqbal Block 7", "North Nazimabad Block H", "Clifton Block 5", "PECHS Block 2"],
    "Rawalpindi": ["Satellite Town", "Bahria Town Phase 4", "Saddar"],
    "Peshawar": ["Hayatabad Phase 3", "University Town"],
}
EMPLOYERS = ["Margalla Software House", "Ravi Textiles Ltd", "Karakoram Foods (Pvt) Ltd", "Indus Valley Logistics"]
MERCHANTS = ["Green Valley Grocers", "Metro Fuel Station 12", "Book Corner Cafe", "Hilltop Pharmacy Store", "Urban Shoe Co"]
MEDICAL_MERCHANTS = ["Hilltop Pharmacy Store"]
CLINICS = ["City Care Clinic", "Northside Family Clinic", "Hope Dental Centre"]
UTILITY_COMPANIES = ["City Power Co", "Metro Gas Supply", "Fibernet Internet"]
FEMALE_RELATIVES = ["sister", "mother", "aunt"]
MALE_RELATIVES = ["brother", "father", "uncle"]


def make_cnic(random_generator, is_female):
    # A CNIC is 5 digits, 7 digits, then one digit that is even for women and odd for men.
    first_part = str(random_generator.randint(1, 7)) + str(random_generator.randint(1000, 9999))
    middle_part = str(random_generator.randint(1000000, 9999999))
    last_digit = random_generator.randint(0, 4) * 2
    if not is_female:
        last_digit = last_digit + 1
    return first_part + "-" + middle_part + "-" + str(last_digit)


def make_mobile_number(random_generator):
    network_code = random_generator.randint(300, 349)
    subscriber_number = random_generator.randint(1000000, 9999999)
    return "+92 " + str(network_code) + " " + str(subscriber_number)


def make_address_lines(random_generator):
    city = random_generator.choice(list(CITIES_WITH_AREAS))
    area = random_generator.choice(CITIES_WITH_AREAS[city])
    house_number = random_generator.randint(1, 450)
    street_number = random_generator.randint(1, 60)
    first_line = "House " + str(house_number) + ", Street " + str(street_number)
    second_line = area + ", " + city
    return [first_line, second_line]


def calculate_iban_check_digits(country_code, basic_account_number):
    # ISO 13616: move the country code and "00" to the end, turn letters into numbers
    # (A=10 ... Z=35), and the check digits are 98 minus the remainder after dividing by 97.
    rearranged = basic_account_number + country_code + "00"
    digits_only = ""
    for character in rearranged:
        if character.isdigit():
            digits_only = digits_only + character
        else:
            digits_only = digits_only + str(ord(character) - ord("A") + 10)

    check_number = 98 - (int(digits_only) % 97)
    if check_number < 10:
        return "0" + str(check_number)
    return str(check_number)


def make_account_numbers(random_generator):
    account_digits = ""
    for digit_index in range(16):
        account_digits = account_digits + str(random_generator.randint(0, 9))

    basic_account_number = BANK_CODE + account_digits
    iban = "PK" + calculate_iban_check_digits("PK", basic_account_number) + basic_account_number
    return account_digits, iban


def group_in_fours(text):
    grouped_text = ""
    for character_index in range(len(text)):
        if character_index > 0 and character_index % 4 == 0:
            grouped_text = grouped_text + " "
        grouped_text = grouped_text + text[character_index]
    return grouped_text


def format_amount(amount):
    return "{:,.2f}".format(amount)


def make_customer(random_generator, fake_data):
    is_female = random_generator.random() < 0.5
    if is_female:
        first_name = fake_data.first_name_female()
    else:
        first_name = fake_data.first_name_male()
    last_name = fake_data.last_name()

    account_digits, iban = make_account_numbers(random_generator)
    # example.com is reserved for examples, so no generated address can reach a real inbox.
    email_address = first_name.lower() + "." + last_name.lower() + str(random_generator.randint(1, 99)) + "@example.com"

    return {
        "first_name": first_name,
        "full_name": first_name + " " + last_name,
        "cnic": make_cnic(random_generator, is_female),
        "mobile_number": make_mobile_number(random_generator),
        "address_lines": make_address_lines(random_generator),
        "email_address": email_address.replace(" ", ""),
        "account_digits": account_digits,
        "iban": iban,
        "employer": random_generator.choice(EMPLOYERS),
    }


def make_transactions(random_generator, fake_data, customer, opening_balance):
    # The relative's name must match the relationship, or the document looks generated.
    if random_generator.random() < 0.5:
        relative = random_generator.choice(FEMALE_RELATIVES)
        relative_first_name = fake_data.first_name_female()
    else:
        relative = random_generator.choice(MALE_RELATIVES)
        relative_first_name = fake_data.first_name_male()

    # Each description is a list of parts, so a name inside a sentence gets its own box.
    planned_rows = [
        {"kind": "credit", "amount": random_generator.randint(120, 450) * 1000,
         "parts": [["Salary credit ", "transaction_description"], [customer["employer"], "employer_name"]]},
        {"kind": "debit", "amount": random_generator.randint(5, 60) * 500,
         "parts": [["IBFT to ", "transaction_description"], [fake_data.name(), "person_name"]]},
        {"kind": "debit", "amount": random_generator.randint(2, 40) * 500,
         "parts": [["Sent to my " + relative + " ", "transaction_description"],
                   [relative_first_name, "person_name"]]},
        {"kind": "debit", "amount": random_generator.randint(15, 120) * 100,
         "parts": [["Payment ", "transaction_description"], [random_generator.choice(CLINICS), "medical_remark"]]},
    ]

    extra_row_count = random_generator.randint(8, 12)
    for row_index in range(extra_row_count):
        row_type = random_generator.choice(["shop", "shop", "atm", "utility", "cheque", "incoming"])
        if row_type == "shop":
            amount = random_generator.randint(5, 300) * 50
            merchant = random_generator.choice(MERCHANTS)
            # A pharmacy reveals health, so the project counts it as private like a clinic.
            if merchant in MEDICAL_MERCHANTS:
                merchant_category = "medical_remark"
            else:
                merchant_category = "merchant_name"
            planned_rows.append({"kind": "debit", "amount": amount,
                                 "parts": [["POS purchase ", "transaction_description"],
                                           [merchant, merchant_category]]})
        elif row_type == "atm":
            planned_rows.append({"kind": "debit", "amount": random_generator.randint(1, 20) * 1000,
                                 "parts": [["ATM cash withdrawal", "transaction_description"]]})
        elif row_type == "utility":
            planned_rows.append({"kind": "debit", "amount": random_generator.randint(20, 250) * 100,
                                 "parts": [["Bill payment ", "transaction_description"],
                                           [random_generator.choice(UTILITY_COMPANIES), "merchant_name"]]})
        elif row_type == "cheque":
            planned_rows.append({"kind": "debit", "amount": random_generator.randint(10, 200) * 500,
                                 "parts": [["Cheque no. ", "transaction_description"],
                                           [str(random_generator.randint(100000, 999999)), "cheque_number"]]})
        else:
            planned_rows.append({"kind": "credit", "amount": random_generator.randint(5, 80) * 500,
                                 "parts": [["IBFT from ", "transaction_description"], [fake_data.name(), "person_name"]]})

    random_generator.shuffle(planned_rows)
    days_of_month = sorted(random_generator.sample(range(1, 32), len(planned_rows)))

    transactions = []
    running_balance = opening_balance
    for row_index in range(len(planned_rows)):
        planned_row = planned_rows[row_index]
        amount = planned_row["amount"]

        # A statement never shows a negative balance, so a debit is capped at what is available.
        if planned_row["kind"] == "debit":
            if amount > running_balance:
                amount = int(running_balance / 2)
            running_balance = running_balance - amount
        else:
            running_balance = running_balance + amount

        transactions.append({
            "date": str(days_of_month[row_index]).zfill(2) + " Oct 2026",
            "kind": planned_row["kind"],
            "amount": amount,
            "balance": running_balance,
            "parts": planned_row["parts"],
        })
    return transactions


def draw_text_item(page, text, x_position, baseline_from_top, font_name, font_size, category, field_name,
                   align="left"):
    """Draws text and records its box. Positions are measured from the top of the page."""
    text_width = pdfmetrics.stringWidth(text, font_name, font_size)
    if align == "right":
        left_edge = x_position - text_width
    else:
        left_edge = x_position

    # ReportLab measures from the bottom of the page, so the vertical position is flipped.
    page["canvas"].setFont(font_name, font_size)
    page["canvas"].drawString(left_edge, PAGE_HEIGHT - baseline_from_top, text)

    ascent, descent = pdfmetrics.getAscentDescent(font_name, font_size)
    page["items"].append({
        "page": page["page_number"],
        "category": category,
        "field_name": field_name,
        "text": text,
        "box": [round(left_edge, 2), round(baseline_from_top - ascent, 2),
                round(left_edge + text_width, 2), round(baseline_from_top - descent, 2)],
    })
    return left_edge + text_width


def draw_labelled_value(page, label, value, label_x, value_x, baseline_from_top, category, field_name):
    draw_text_item(page, label, label_x, baseline_from_top, "Helvetica-Bold", 9, "field_label", field_name + "_label")
    draw_text_item(page, value, value_x, baseline_from_top, "Helvetica", 9, category, field_name)


def draw_specimen_watermark(pdf_canvas):
    pdf_canvas.saveState()
    pdf_canvas.setFillGray(0.9)
    pdf_canvas.setFont("Helvetica-Bold", 90)
    pdf_canvas.translate(PAGE_WIDTH / 2, PAGE_HEIGHT / 2)
    pdf_canvas.rotate(35)
    pdf_canvas.drawCentredString(0, 0, "SPECIMEN")
    pdf_canvas.restoreState()


def draw_qr_code(page, payload, left_edge, top_from_top, size):
    qr_widget = qr.QrCodeWidget(payload)
    widget_left, widget_bottom, widget_right, widget_top = qr_widget.getBounds()
    drawing = Drawing(size, size,
                      transform=[size / (widget_right - widget_left), 0, 0, size / (widget_top - widget_bottom), 0, 0])
    drawing.add(qr_widget)
    renderPDF.draw(drawing, page["canvas"], left_edge, PAGE_HEIGHT - top_from_top - size)

    page["items"].append({
        "page": page["page_number"],
        "category": "qr_code",
        "field_name": "statement_qr_code",
        "text": payload,
        "box": [left_edge, top_from_top, left_edge + size, top_from_top + size],
    })


def draw_bank_statement(pdf_path, customer, transactions, opening_balance, relationship_manager_name, branch):
    # Invariant mode leaves out the creation time, so the same seed always gives the same file.
    pdf_canvas = canvas.Canvas(pdf_path, pagesize=A4, invariant=1)
    # A neutral title, because PDF metadata is one of the places real names leak from.
    pdf_canvas.setTitle("Account statement")
    pdf_canvas.setAuthor("Specimen generator")
    page = {"canvas": pdf_canvas, "items": [], "page_number": 1}

    draw_specimen_watermark(pdf_canvas)

    # Header
    draw_text_item(page, BANK_NAME, LEFT_MARGIN, 50, "Helvetica-Bold", 16, "bank_name", "bank_name")
    draw_text_item(page, branch["name"], LEFT_MARGIN, 66, "Helvetica", 9, "branch_name", "branch_name")
    draw_text_item(page, "Account Statement", RIGHT_EDGE, 50, "Helvetica-Bold", 14, "heading", "title", align="right")
    draw_text_item(page, "01 Oct 2026 to 31 Oct 2026", RIGHT_EDGE, 66, "Helvetica", 9, "statement_period",
                   "statement_period", align="right")
    pdf_canvas.line(LEFT_MARGIN, PAGE_HEIGHT - 80, RIGHT_EDGE, PAGE_HEIGHT - 80)

    # Customer details on the left
    line_from_top = 105
    draw_labelled_value(page, "Account holder", customer["full_name"], LEFT_MARGIN, 125, line_from_top,
                        "person_name", "account_holder")
    line_from_top = line_from_top + 15
    draw_labelled_value(page, "CNIC", customer["cnic"], LEFT_MARGIN, 125, line_from_top, "national_id", "cnic")
    line_from_top = line_from_top + 15
    draw_labelled_value(page, "Address", customer["address_lines"][0], LEFT_MARGIN, 125, line_from_top,
                        "address", "address_line_1")
    line_from_top = line_from_top + 13
    draw_text_item(page, customer["address_lines"][1], 125, line_from_top, "Helvetica", 9, "address", "address_line_2")
    line_from_top = line_from_top + 15
    draw_labelled_value(page, "Mobile", customer["mobile_number"], LEFT_MARGIN, 125, line_from_top,
                        "phone_number", "mobile_number")
    line_from_top = line_from_top + 15
    draw_labelled_value(page, "Email", customer["email_address"], LEFT_MARGIN, 125, line_from_top,
                        "email_address", "email_address")

    # Account details on the right
    line_from_top = 105
    draw_labelled_value(page, "Account number", group_in_fours(customer["account_digits"]), 320, 405, line_from_top,
                        "account_number", "account_number")
    line_from_top = line_from_top + 15
    draw_labelled_value(page, "IBAN", group_in_fours(customer["iban"]), 320, 405, line_from_top, "iban", "iban")
    line_from_top = line_from_top + 15
    draw_labelled_value(page, "Account type", "Current account", 320, 405, line_from_top, "account_type",
                        "account_type")
    line_from_top = line_from_top + 15
    draw_labelled_value(page, "Currency", "PKR", 320, 405, line_from_top, "currency", "currency")
    line_from_top = line_from_top + 15
    draw_labelled_value(page, "Branch code", branch["code"], 320, 405, line_from_top, "branch_code", "branch_code")

    # Summary
    total_credits = 0
    total_debits = 0
    for transaction in transactions:
        if transaction["kind"] == "credit":
            total_credits = total_credits + transaction["amount"]
        else:
            total_debits = total_debits + transaction["amount"]
    closing_balance = transactions[-1]["balance"]

    summary_values = [
        ["Opening balance", opening_balance, "opening_balance"],
        ["Total credits", total_credits, "total_credits"],
        ["Total debits", total_debits, "total_debits"],
        ["Closing balance", closing_balance, "closing_balance"],
    ]
    column_width = (RIGHT_EDGE - LEFT_MARGIN) / 4
    for summary_index in range(len(summary_values)):
        label, amount, field_name = summary_values[summary_index]
        column_left = LEFT_MARGIN + summary_index * column_width
        draw_text_item(page, label, column_left, 215, "Helvetica-Bold", 9, "field_label", field_name + "_label")
        draw_text_item(page, "PKR " + format_amount(amount), column_left, 230, "Helvetica", 10, "balance", field_name)

    # Transaction table
    table_header_from_top = 265
    draw_text_item(page, "Date", LEFT_MARGIN, table_header_from_top, "Helvetica-Bold", 9, "field_label", "date_header")
    draw_text_item(page, "Description", 105, table_header_from_top, "Helvetica-Bold", 9, "field_label",
                   "description_header")
    draw_text_item(page, "Debit", 400, table_header_from_top, "Helvetica-Bold", 9, "field_label", "debit_header",
                   align="right")
    draw_text_item(page, "Credit", 470, table_header_from_top, "Helvetica-Bold", 9, "field_label", "credit_header",
                   align="right")
    draw_text_item(page, "Balance", RIGHT_EDGE, table_header_from_top, "Helvetica-Bold", 9, "field_label",
                   "balance_header", align="right")
    pdf_canvas.line(LEFT_MARGIN, PAGE_HEIGHT - table_header_from_top - 5, RIGHT_EDGE,
                    PAGE_HEIGHT - table_header_from_top - 5)

    row_from_top = table_header_from_top + 20
    for transaction in transactions:
        draw_text_item(page, transaction["date"], LEFT_MARGIN, row_from_top, "Helvetica", 8.5, "transaction_date",
                       "transaction_date")

        description_x = 105
        for part_text, part_category in transaction["parts"]:
            description_x = draw_text_item(page, part_text, description_x, row_from_top, "Helvetica", 8.5,
                                           part_category, "transaction_description")

        if transaction["kind"] == "debit":
            amount_column = 400
        else:
            amount_column = 470
        draw_text_item(page, format_amount(transaction["amount"]), amount_column, row_from_top, "Helvetica", 8.5,
                       "transaction_amount", "transaction_amount", align="right")
        draw_text_item(page, format_amount(transaction["balance"]), RIGHT_EDGE, row_from_top, "Helvetica", 8.5,
                       "balance", "running_balance", align="right")
        row_from_top = row_from_top + 16

    # Footer: the relationship manager's name in small print is a deliberate trap for detectors.
    draw_qr_code(page, "SPECIMEN|" + customer["iban"] + "|" + customer["full_name"], RIGHT_EDGE - 70, 690, 70)

    footer_x = draw_text_item(page, "Queries? Contact your relationship manager ", LEFT_MARGIN, 795, "Helvetica", 7,
                              "footer_text", "footer_text")
    footer_x = draw_text_item(page, relationship_manager_name, footer_x, 795, "Helvetica", 7, "person_name",
                              "relationship_manager")
    footer_x = draw_text_item(page, " at ", footer_x, 795, "Helvetica", 7, "footer_text", "footer_text")
    # The number given for a named staff member is counted as private, like the name beside it.
    footer_x = draw_text_item(page, branch["phone"], footer_x, 795, "Helvetica", 7, "phone_number",
                              "relationship_manager_phone")
    draw_text_item(page, ".", footer_x, 795, "Helvetica", 7, "footer_text", "footer_text")

    footer_x = draw_text_item(page, "Account ending ", LEFT_MARGIN, 808, "Helvetica", 7, "footer_text", "footer_text")
    footer_x = draw_text_item(page, customer["account_digits"][-4:], footer_x, 808, "Helvetica", 7,
                              "account_number_partial", "account_number_last_digits")
    draw_text_item(page, " | Page 1 of 1 | SPECIMEN document, not a real statement", footer_x, 808, "Helvetica", 7,
                   "footer_text", "footer_text")

    pdf_canvas.showPage()
    pdf_canvas.save()

    utility_questions = [
        {"question": "What is the closing balance?", "answer": "PKR " + format_amount(closing_balance)},
        {"question": "What is the opening balance?", "answer": "PKR " + format_amount(opening_balance)},
        {"question": "What are the total debits?", "answer": "PKR " + format_amount(total_debits)},
        {"question": "Which period does the statement cover?", "answer": "01 Oct 2026 to 31 Oct 2026"},
        {"question": "What type of account is it?", "answer": "Current account"},
    ]
    # Every answer is printed text, so a question counts as answerable when its answer is still
    # readable in the redacted output. A count such as "12" would match dates, so none is asked.
    for transaction in transactions:
        if transaction["parts"][-1][1] == "merchant_name":
            utility_questions.append({"question": "Which shop or company was paid on " + transaction["date"] + "?",
                                      "answer": transaction["parts"][-1][0]})
            break
    return page["items"], utility_questions


def draw_preview(pdf_path, items, preview_path):
    pdf_document = pypdfium2.PdfDocument(pdf_path)
    scale = PREVIEW_DOTS_PER_INCH / 72
    page_image = pdf_document[0].render(scale=scale).to_pil().convert("RGB")
    pdf_document.close()

    drawing = ImageDraw.Draw(page_image)
    for item in items:
        # Only sensitive-looking categories are outlined, so the preview stays readable.
        if item["category"] in ["field_label", "footer_text", "transaction_description", "heading"]:
            continue
        scaled_box = []
        for coordinate in item["box"]:
            scaled_box.append(coordinate * scale)
        drawing.rectangle(scaled_box, outline="red", width=2)
    page_image.save(preview_path)


def generate_split(split_name, first_seed, document_count):
    split_folder = os.path.join(GENERATED_FOLDER, split_name)
    os.makedirs(split_folder, exist_ok=True)
    os.makedirs(GROUND_TRUTH_FOLDER, exist_ok=True)
    ground_truth_path = os.path.join(GROUND_TRUTH_FOLDER, "generated_" + split_name + ".jsonl")

    with open(ground_truth_path, "w", encoding="utf-8") as ground_truth_file:
        for document_index in range(document_count):
            seed = first_seed + document_index
            random_generator = random.Random(seed)
            fake_data = Faker("en_PK")
            fake_data.seed_instance(seed)

            customer = make_customer(random_generator, fake_data)
            opening_balance = random_generator.randint(20, 300) * 1000
            transactions = make_transactions(random_generator, fake_data, customer, opening_balance)
            branch_city = customer["address_lines"][1].split(", ")[-1]
            branch = {
                "name": branch_city + " Main Branch",
                "code": str(random_generator.randint(1000, 9999)),
                "phone": "+92 " + LANDLINE_AREA_CODE_BY_CITY[branch_city] + " "
                         + str(random_generator.randint(1000000, 9999999)),
            }

            # A neutral file name, because real file names often contain a person's name.
            document_name = "statement_" + str(seed)
            pdf_path = os.path.join(split_folder, document_name + ".pdf")
            items, utility_questions = draw_bank_statement(
                pdf_path, customer, transactions, opening_balance, fake_data.name(), branch
            )

            ground_truth_record = {
                "document_id": "generated/" + split_name + "/" + document_name,
                "dataset": "generated",
                "template": "bank_statement_classic",
                "region": "pk",
                "seed": seed,
                "pdf_path": os.path.relpath(pdf_path, DATA_FOLDER).replace("\\", "/"),
                "coordinate_unit": "pdf_points",
                "pages": [{"page_number": 1, "width": round(PAGE_WIDTH, 2), "height": round(PAGE_HEIGHT, 2)}],
                "items": items,
                "utility_questions": utility_questions,
            }
            ground_truth_file.write(json.dumps(ground_truth_record, ensure_ascii=False) + "\n")

            if document_index == 0:
                draw_preview(pdf_path, items, os.path.join(split_folder, document_name + "_preview.png"))

    print("Wrote " + str(document_count) + " documents to " + split_folder)


if __name__ == "__main__":
    for split_name in SPLITS:
        generate_split(split_name, SPLITS[split_name]["first_seed"], SPLITS[split_name]["document_count"])
