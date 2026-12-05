"""
Simple automated tests for the Password Strength Analyzer.

Run them with:
    python -m unittest test_password_analyzer.py -v

Each test checks one small piece of behavior. If a test fails, it tells you
which check is not working the way we expect.
"""

import unittest

import password_analyzer as pa

# A tiny list used only for testing, so the tests do not depend on the real file.
TEST_COMMON = {"password", "qwerty", "monkey", "summer"}


class TestCharacterTypes(unittest.TestCase):
    def test_detects_all_types(self):
        types = pa.check_character_types("Abc123!")
        self.assertTrue(all(types.values()))

    def test_detects_missing_types(self):
        types = pa.check_character_types("abc")
        self.assertTrue(types["lowercase"])
        self.assertFalse(types["uppercase"])
        self.assertFalse(types["digits"])
        self.assertFalse(types["symbols"])


class TestCommonPasswords(unittest.TestCase):
    def test_exact_match(self):
        self.assertTrue(pa.is_common_password("password", TEST_COMMON))

    def test_ignores_capital_letters(self):
        self.assertTrue(pa.is_common_password("PASSWORD", TEST_COMMON))

    def test_look_alike_symbols(self):
        self.assertTrue(pa.is_common_password("P@ssw0rd", TEST_COMMON))

    def test_trailing_numbers_and_symbols(self):
        self.assertTrue(pa.is_common_password("Summer2024!", TEST_COMMON))

    def test_unique_password_is_not_common(self):
        self.assertFalse(pa.is_common_password("xK9#mLp2$vQz", TEST_COMMON))


class TestPatterns(unittest.TestCase):
    def test_repeated_characters(self):
        self.assertTrue(pa.find_patterns("aaab"))

    def test_number_sequence(self):
        self.assertTrue(pa.find_patterns("x1234y"))

    def test_reverse_sequence(self):
        self.assertTrue(pa.find_patterns("x4321y"))

    def test_keyboard_pattern(self):
        self.assertTrue(pa.find_patterns("myqwerty"))

    def test_no_patterns(self):
        self.assertEqual(pa.find_patterns("xK9#mLp2"), [])


class TestScoringAndRating(unittest.TestCase):
    def test_empty_password_scores_zero(self):
        result = pa.analyze_password("", TEST_COMMON)
        self.assertEqual(result["score"], 0)
        self.assertEqual(result["rating"], "Weak")

    def test_common_password_is_weak(self):
        result = pa.analyze_password("Password1!", TEST_COMMON)
        self.assertEqual(result["rating"], "Weak")
        self.assertTrue(result["is_common"])

    def test_short_simple_password_is_weak(self):
        self.assertEqual(pa.analyze_password("abc", TEST_COMMON)["rating"], "Weak")

    def test_pattern_password_is_not_strong(self):
        result = pa.analyze_password("abcd1234XYZ!", TEST_COMMON)
        self.assertNotEqual(result["rating"], "Strong")

    def test_long_random_password_is_strong(self):
        result = pa.analyze_password("xK9#mLp2$vQz7!Rt", TEST_COMMON)
        self.assertEqual(result["rating"], "Strong")
        self.assertEqual(result["score"], 100)

    def test_score_stays_between_0_and_100(self):
        for password in ["a", "aaaa", "xK9#mLp2$vQz7!Rt" * 3, "1234qwerty"]:
            score = pa.analyze_password(password, TEST_COMMON)["score"]
            self.assertGreaterEqual(score, 0)
            self.assertLessEqual(score, 100)


class TestSuggestions(unittest.TestCase):
    def test_suggests_missing_symbol(self):
        result = pa.analyze_password("Abcdefgh9xyz", TEST_COMMON)
        self.assertTrue(any("symbol" in tip.lower() for tip in result["suggestions"]))

    def test_strong_password_gets_positive_message(self):
        result = pa.analyze_password("xK9#mLp2$vQz7!Rt", TEST_COMMON)
        self.assertIn("Great job", result["suggestions"][0])


class TestCrackTime(unittest.TestCase):
    def test_format_duration_units(self):
        self.assertEqual(pa.format_duration(0.5), "less than a second")
        self.assertEqual(pa.format_duration(120), "2 minutes")
        self.assertEqual(pa.format_duration(7200), "2 hours")

    def test_common_password_cracked_instantly(self):
        result = pa.analyze_password("monkey", TEST_COMMON)
        self.assertIn("instantly", result["crack_time"])

    def test_longer_password_takes_longer(self):
        short = pa.estimate_crack_time("abcdefgh", pa.check_character_types("abcdefgh"), False)
        long_ = pa.estimate_crack_time("abcdefghijklmnop", pa.check_character_types("abcdefghijklmnop"), False)
        self.assertNotEqual(short, long_)


if __name__ == "__main__":
    unittest.main()
