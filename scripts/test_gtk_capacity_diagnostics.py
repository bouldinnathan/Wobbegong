"""Diagnostic framing controls; no product runtime or GTK workflow is run."""
import unittest

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from gtk_capacity_diagnostics import (
    CAPACITY_PREFIXES,
    LIBTEST_PREFIX,
    MAX_CAPTURE_BYTES,
    normalize_capacity_test_header,
)


class CapacityTestHeaderTests(unittest.TestCase):
    def test_bare_records_are_unchanged(self):
        data = b"running 1 test\nnative-send-preparation-capacity-observation=absent\n"
        self.assertEqual(normalize_capacity_test_header(data), data)

    def test_exact_test_prefix_for_each_fixed_record(self):
        rows = [b"native-send-preparation-capacity=[1, 2, 3]\n"]
        rows += [CAPACITY_PREFIXES[1] + value + b"\n"
                 for value in [b"absent", b"malformed", b"inconsistent"]]
        for row in rows:
            with self.subTest(row=row):
                self.assertEqual(normalize_capacity_test_header(LIBTEST_PREFIX + row), row)

    def test_foreign_test_name_and_arbitrary_prefix_stay_unrecognized(self):
        row = b"native-send-preparation-capacity-observation=absent\n"
        for prefix in [b"test foreign ... ", b"PRIVATE_SENTINEL ", b" " + LIBTEST_PREFIX]:
            with self.subTest(prefix=prefix):
                self.assertEqual(normalize_capacity_test_header(prefix + row), prefix + row)

    def test_header_only_removed_at_the_beginning_of_a_line(self):
        data = b"private " + LIBTEST_PREFIX + CAPACITY_PREFIXES[1] + b"absent\n"
        self.assertEqual(normalize_capacity_test_header(data), data)

    def test_other_records_are_not_normalized(self):
        data = LIBTEST_PREFIX + b"PRIVATE_SENTINEL\n"
        self.assertEqual(normalize_capacity_test_header(data), data)

    def test_duplicate_and_contradictory_rows_preserved_for_strict_parser(self):
        first = CAPACITY_PREFIXES[1] + b"absent\n"
        second = CAPACITY_PREFIXES[1] + b"inconsistent\n"
        data = LIBTEST_PREFIX + first + second
        self.assertEqual(normalize_capacity_test_header(data), first + second)

    def test_malformed_capacity_data_stays_available_for_refusal(self):
        row = CAPACITY_PREFIXES[0] + b"[PRIVATE_SENTINEL]\n"
        self.assertEqual(normalize_capacity_test_header(LIBTEST_PREFIX + row), row)

    def test_line_terminators_and_missing_final_newline_preserved(self):
        for ending in [b"\n", b"\r\n", b""]:
            row = CAPACITY_PREFIXES[1] + b"absent" + ending
            self.assertEqual(normalize_capacity_test_header(LIBTEST_PREFIX + row), row)

    def test_capture_bound_is_retained(self):
        self.assertEqual(normalize_capacity_test_header(b"x" * MAX_CAPTURE_BYTES), b"x" * MAX_CAPTURE_BYTES)
        self.assertEqual(normalize_capacity_test_header(b"x" * (MAX_CAPTURE_BYTES + 1)), b"")


if __name__ == "__main__":
    unittest.main()
