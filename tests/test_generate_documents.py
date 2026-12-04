import random

from blackout.detectors import is_valid_iban
from evaluation.generate_documents import (
    calculate_iban_check_digits,
    group_in_fours,
    make_account_numbers,
    make_cnic,
)


def test_known_iban_check_digits():
    # GB82 WEST 1234 5698 7654 32 is the standard example IBAN from ISO 13616.
    assert calculate_iban_check_digits("GB", "WEST12345698765432") == "82"


def test_generated_ibans_are_valid():
    random_generator = random.Random(7)

    for attempt_number in range(200):
        account_digits, iban = make_account_numbers(random_generator)
        assert len(iban) == 24
        assert iban.startswith("PK")
        assert iban.endswith(account_digits)
        assert is_valid_iban(iban)


def test_changed_digit_makes_iban_invalid():
    account_digits, iban = make_account_numbers(random.Random(3))
    last_digit = int(iban[-1])
    changed_iban = iban[:-1] + str((last_digit + 1) % 10)

    assert not is_valid_iban(changed_iban)


def test_cnic_format_and_gender_digit():
    random_generator = random.Random(11)

    for attempt_number in range(100):
        female_cnic = make_cnic(random_generator, is_female=True)
        male_cnic = make_cnic(random_generator, is_female=False)

        assert len(female_cnic) == 15
        assert female_cnic[5] == "-" and female_cnic[13] == "-"
        assert int(female_cnic[-1]) % 2 == 0
        assert int(male_cnic[-1]) % 2 == 1


def test_group_in_fours():
    assert group_in_fours("PK03SPCB1651") == "PK03 SPCB 1651"
    assert group_in_fours("12345") == "1234 5"
