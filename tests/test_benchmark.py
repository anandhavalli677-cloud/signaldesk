"""Check the estimator and grading criteria independently of model outputs."""

from fractions import Fraction
import unittest

from benchmarks.pass_at_k import fixtures, grade, pass_at_k


class BenchmarkTests(unittest.TestCase):
    def test_every_possible_success_count_for_six_draws(self):
        expected = [0, Fraction(1, 3), Fraction(3, 5), Fraction(4, 5), Fraction(14, 15), 1, 1]
        for correct in range(7):
            with self.subTest(correct=correct):
                self.assertEqual(pass_at_k(6, correct, 2), expected[correct])
                self.assertEqual(pass_at_k(6, correct, 6), int(correct > 0))

    def test_invalid_counts(self):
        for values in [(1, 1, 2), (6, -1, 2), (6, 7, 2), (6, 4, 0)]:
            with self.subTest(values=values), self.assertRaises(ValueError):
                pass_at_k(*values)

    def test_grader_accepts_only_the_ordered_pairs(self):
        example = list(fixtures())[-1]
        query = "SELECT 3 AS creation_seq, 6 AS grant_seq UNION ALL SELECT 1, 4 UNION ALL SELECT 2, 5"
        self.assertIsNone(grade(query, [example]))
        for wrong in [
            query.replace("1, 4", "1, 5"),
            query.replace("creation_seq", "wrong_alias"),
            query + " ORDER BY 2",
            query + " UNION ALL SELECT 2, 5",
            query.replace("SELECT 3", "SELECT 3.0"),
            "SELECT * FROM missing",
        ]:
            with self.subTest(wrong=wrong):
                self.assertEqual(grade(wrong, [example]), example[0])
