#!/usr/bin/env python3
"""
Password Strength Analyzer
==========================

A simple command-line tool that checks how strong a password is and gives
advice on how to improve it.

What it checks:
    1. Basic rules      - length, uppercase, lowercase, numbers, symbols
    2. Common passwords - compares against a list of leaked/popular passwords
    3. Weak patterns    - repeated characters, "abcd"/"1234" runs, "qwerty" runs
    4. Score and rating - Weak, Moderate, or Strong
    5. Suggestions      - specific tips to improve the password
    6. Crack-time guess - a rough estimate of how long a brute-force attack takes

How to run:
    python password_analyzer.py                       (type passwords one by one)
    python password_analyzer.py --file passwords.txt  (check a whole list)

Only the Python standard library is used, so nothing needs to be installed.
"""

import argparse
import getpass
import re
import string
from pathlib import Path

# ---------------------------------------------------------------------------
# Settings (constants). Change these to tune how strict the tool is.
# ---------------------------------------------------------------------------

# The common-password list lives in the same folder as this script.
COMMON_PASSWORDS_FILE = Path(__file__).with_name("common_passwords.txt")

MIN_LENGTH = 8            # Anything shorter than this is flagged as too short
RECOMMENDED_LENGTH = 12   # Passwords this long or longer earn a bonus

# Rating thresholds (the score runs from 0 to 100)
WEAK_BELOW = 40
STRONG_AT_OR_ABOVE = 70

# Points removed for each type of weak pattern that is found
PATTERN_PENALTY = 25

# Assumed attacker speed for the crack-time estimate: 10 billion guesses per
# second, which is realistic for a fast offline attack with a powerful computer.
GUESSES_PER_SECOND = 10_000_000_000

# Attackers know people swap letters for look-alike symbols ("p@ssw0rd").
# This table turns those symbols back into letters before we check the list.
LEET_TABLE = str.maketrans(
    {"@": "a", "4": "a", "0": "o", "1": "i", "3": "e", "$": "s", "5": "s", "7": "t"}
)

# Source strings used to detect runs such as "abcd", "1234", or "qwer"
LETTER_SEQUENCE = string.ascii_lowercase
DIGIT_SEQUENCE = string.digits
KEYBOARD_ROWS = ["qwertyuiop", "asdfghjkl", "zxcvbnm"]


# ---------------------------------------------------------------------------
# Step 1: Loading the common-password list
# ---------------------------------------------------------------------------

def load_common_passwords(file_path=COMMON_PASSWORDS_FILE):
    """Read the common-password file and return its entries as a set.

    A set is used because checking "is this item in the set?" is very fast,
    even for a list of thousands of passwords.
    If the file is missing, an empty set is returned so the program still runs.
    """
    try:
        with open(file_path, "r", encoding="utf-8", errors="ignore") as file:
            return {line.strip().lower() for line in file if line.strip()}
    except FileNotFoundError:
        return set()


# ---------------------------------------------------------------------------
# Step 2: Individual checks
# ---------------------------------------------------------------------------

def check_character_types(password):
    """Report which kinds of characters the password contains.

    Returns a dictionary such as:
        {"lowercase": True, "uppercase": False, "digits": True, "symbols": False}
    """
    return {
        "lowercase": any(char.islower() for char in password),
        "uppercase": any(char.isupper() for char in password),
        "digits": any(char.isdigit() for char in password),
        "symbols": any(char in string.punctuation for char in password),
    }


def is_common_password(password, common_passwords):
    """Return True if the password (or a simple disguise of it) is on the list.

    Attackers try common passwords first, so a match is a serious weakness.
    Besides the exact password, we also check:
        - the password with look-alike symbols undone ("p@ssw0rd" -> "password")
        - the password with trailing numbers/symbols removed ("monkey99!" -> "monkey")
    """
    lowered = password.lower()
    candidates = {lowered, lowered.translate(LEET_TABLE)}

    # Also try each candidate without any digits/symbols stuck on the end
    for candidate in list(candidates):
        candidates.add(candidate.rstrip(string.digits + string.punctuation))

    # Ignore empty strings, then see if any candidate is on the common list
    return any(candidate in common_passwords for candidate in candidates if candidate)


def contains_run(text, source, min_length=4):
    """Return True if `text` contains `min_length` characters in a row that
    also appear (forwards or backwards) in `source`.

    Example: with source "abcdefg..." the text "xabcdy" contains "abcd".
    """
    for start in range(len(text) - min_length + 1):
        chunk = text[start:start + min_length]
        if chunk in source or chunk in source[::-1]:  # [::-1] reverses the text
            return True
    return False


def find_patterns(password):
    """Look for easy-to-guess patterns and return a list of short descriptions.

    An empty list means no weak patterns were found.
    """
    lowered = password.lower()
    patterns = []

    # 3 or more of the same character in a row, e.g. "aaa" or "!!!"
    if re.search(r"(.)\1{2,}", password):
        patterns.append("repeated characters (like 'aaa' or '111')")

    # Straight runs such as "abcd", "dcba", "1234", or "4321"
    if contains_run(lowered, LETTER_SEQUENCE) or contains_run(lowered, DIGIT_SEQUENCE):
        patterns.append("a sequence (like 'abcd' or '1234')")

    # Keyboard runs such as "qwer", "asdf", or "zxcv"
    if any(contains_run(lowered, row) for row in KEYBOARD_ROWS):
        patterns.append("a keyboard pattern (like 'qwerty' or 'asdf')")

    return patterns


# ---------------------------------------------------------------------------
# Step 3: Scoring
# ---------------------------------------------------------------------------

def calculate_score(password, character_types, common, patterns):
    """Combine all the checks into one score from 0 (worst) to 100 (best).

    Scoring rules:
        - Length:     2.5 points per character, up to 16 characters (max 40)
        - Variety:    10 points for each type of character used    (max 40)
        - Bonus:      20 points if the password is 12+ characters long
        - Patterns:   25 points removed for each weak pattern found
        - Common:     a common password can never score above 10
    """
    length_points = min(len(password), 16) * 2.5
    variety_points = 10 * sum(character_types.values())  # True counts as 1
    bonus_points = 20 if len(password) >= RECOMMENDED_LENGTH else 0

    score = length_points + variety_points + bonus_points
    score -= PATTERN_PENALTY * len(patterns)

    if common:
        score = min(score, 10)

    # Keep the score between 0 and 100 and make it a whole number
    return int(max(0, min(100, score)))


def get_rating(score):
    """Turn a numeric score into a simple label."""
    if score < WEAK_BELOW:
        return "Weak"
    if score < STRONG_AT_OR_ABOVE:
        return "Moderate"
    return "Strong"


# ---------------------------------------------------------------------------
# Step 4: Crack-time estimate (stretch feature)
# ---------------------------------------------------------------------------

def format_duration(seconds):
    """Convert a number of seconds into easy-to-read text."""
    if seconds < 1:
        return "less than a second"
    if seconds < 60:
        return f"{seconds:.0f} seconds"
    if seconds < 3600:
        return f"{seconds / 60:.0f} minutes"
    if seconds < 86_400:
        return f"{seconds / 3600:.0f} hours"
    if seconds < 31_536_000:
        return f"{seconds / 86_400:.0f} days"

    years = seconds / 31_536_000
    if years >= 1e12:
        return "over a trillion years"
    if years >= 1e9:
        return "billions of years"
    if years >= 1e6:
        return "millions of years"
    if years >= 1000:
        return "thousands of years"
    return f"{years:,.0f} years"


def estimate_crack_time(password, character_types, common):
    """Roughly estimate how long a brute-force attack would take.

    Idea: count how many different characters could appear in each position
    (the "pool"), then work out how many combinations exist. On average an
    attacker finds the password after trying about half of them.

    This is only an estimate. A common password falls to a dictionary attack
    almost instantly, no matter how long it looks.
    """
    if not password:
        return "instantly"
    if common:
        return "instantly (it is on common password lists)"

    pool_size = 0
    if character_types["lowercase"]:
        pool_size += 26
    if character_types["uppercase"]:
        pool_size += 26
    if character_types["digits"]:
        pool_size += 10
    if character_types["symbols"]:
        pool_size += len(string.punctuation)  # 32 symbols

    # Python can handle very large whole numbers, so long passwords are fine
    total_combinations = pool_size ** len(password)
    average_seconds = (total_combinations / 2) / GUESSES_PER_SECOND
    return format_duration(average_seconds)


# ---------------------------------------------------------------------------
# Step 5: Suggestions
# ---------------------------------------------------------------------------

def generate_suggestions(password, character_types, common, patterns):
    """Build a list of specific tips based on what was found."""
    suggestions = []

    if not password:
        return ["Enter a password to analyze."]

    if common:
        suggestions.append(
            "This password (or a close variation) appears in common password lists. "
            "Choose something completely different."
        )
    if len(password) < MIN_LENGTH:
        suggestions.append(f"Make it longer. Use at least {MIN_LENGTH} characters.")
    elif len(password) < RECOMMENDED_LENGTH:
        suggestions.append(
            f"Aim for {RECOMMENDED_LENGTH} or more characters for better protection."
        )
    if not character_types["uppercase"]:
        suggestions.append("Add an uppercase letter.")
    if not character_types["lowercase"]:
        suggestions.append("Add a lowercase letter.")
    if not character_types["digits"]:
        suggestions.append("Add a number.")
    if not character_types["symbols"]:
        suggestions.append("Add a symbol (like ! # $ %).")
    for pattern in patterns:
        suggestions.append(f"Avoid {pattern}.")

    if not suggestions:
        suggestions.append("Great job! Consider using a password manager to store it safely.")
    return suggestions


# ---------------------------------------------------------------------------
# Step 6: Putting it all together
# ---------------------------------------------------------------------------

def analyze_password(password, common_passwords):
    """Run every check on one password and return the results in a dictionary."""
    character_types = check_character_types(password)
    common = is_common_password(password, common_passwords) if password else False
    patterns = find_patterns(password)

    score = calculate_score(password, character_types, common, patterns) if password else 0

    return {
        "length": len(password),
        "character_types": character_types,
        "is_common": common,
        "patterns": patterns,
        "score": score,
        "rating": get_rating(score),
        "crack_time": estimate_crack_time(password, character_types, common),
        "suggestions": generate_suggestions(password, character_types, common, patterns),
    }


def print_report(result):
    """Print the results of one analysis in a readable format."""
    types = result["character_types"]
    yes_no = lambda value: "Yes" if value else "No"

    print("\n" + "=" * 50)
    print(f"  Rating: {result['rating']}   (Score: {result['score']}/100)")
    print("=" * 50)
    print(f"  Length:               {result['length']} characters")
    print(f"  Uppercase letters:    {yes_no(types['uppercase'])}")
    print(f"  Lowercase letters:    {yes_no(types['lowercase'])}")
    print(f"  Numbers:              {yes_no(types['digits'])}")
    print(f"  Symbols:              {yes_no(types['symbols'])}")
    print(f"  On common list:       {yes_no(result['is_common'])}")
    print(f"  Weak patterns found:  {', '.join(result['patterns']) or 'None'}")
    print(f"  Estimated crack time: {result['crack_time']}")
    print("\n  Suggestions:")
    for tip in result["suggestions"]:
        print(f"    - {tip}")
    print()


# ---------------------------------------------------------------------------
# Program modes: interactive and batch
# ---------------------------------------------------------------------------

def run_interactive(common_passwords):
    """Ask for passwords one at a time until the user types 'quit'.

    getpass hides what is typed, like most login screens, so nobody
    looking over your shoulder can read the password.
    """
    print("Password Strength Analyzer")
    print("Your typing is hidden for privacy. Type 'quit' to exit.")

    while True:
        password = getpass.getpass("\nEnter a password to check: ")
        if password.lower() == "quit":
            print("Goodbye!")
            break
        print_report(analyze_password(password, common_passwords))


def run_batch(file_path, common_passwords):
    """Check every password in a text file (one per line) and print a summary table."""
    try:
        with open(file_path, "r", encoding="utf-8", errors="ignore") as file:
            passwords = [line.rstrip("\n") for line in file if line.strip()]
    except FileNotFoundError:
        print(f"Error: could not find the file '{file_path}'.")
        return

    print(f"\n{'Password':<24}{'Score':>6}  {'Rating':<10}{'Crack time'}")
    print("-" * 70)
    counts = {"Weak": 0, "Moderate": 0, "Strong": 0}

    for password in passwords:
        result = analyze_password(password, common_passwords)
        counts[result["rating"]] += 1
        print(f"{password[:22]:<24}{result['score']:>6}  {result['rating']:<10}{result['crack_time']}")

    print("-" * 70)
    print(
        f"Checked {len(passwords)} passwords: "
        f"{counts['Weak']} weak, {counts['Moderate']} moderate, {counts['Strong']} strong\n"
    )


def main():
    """Read the command-line options and start the right mode."""
    parser = argparse.ArgumentParser(
        description="Check how strong a password is and get tips to improve it."
    )
    parser.add_argument(
        "--file",
        help="path to a text file with one password per line (batch mode)",
    )
    args = parser.parse_args()

    common_passwords = load_common_passwords()
    if not common_passwords:
        print("Warning: common_passwords.txt was not found or is empty.")
        print("The common-password check will be skipped.\n")

    if args.file:
        run_batch(args.file, common_passwords)
    else:
        run_interactive(common_passwords)


# This line makes sure main() runs only when the file is run directly,
# not when it is imported by another file (like the test file).
if __name__ == "__main__":
    main()
