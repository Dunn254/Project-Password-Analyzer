# Password Strength Analyzer

A Python command-line tool that checks how strong a password is, explains what is wrong with it, and suggests how to improve it. It was built as a final project for a security automation class.

## Table of Contents

1. [Project Objectives](#project-objectives)
2. [Features](#features)
3. [Project Files](#project-files)
4. [Prerequisites and Dependencies](#prerequisites-and-dependencies)
5. [Setup and Running the Tool](#setup-and-running-the-tool)
6. [Example Output](#example-output)
7. [How the Scoring Works](#how-the-scoring-works)
8. [How the Code Is Organized](#how-the-code-is-organized)
9. [Running the Tests](#running-the-tests)
10. [Security Automation Connection](#security-automation-connection)
11. [Limitations](#limitations)
12. [Possible Future Improvements](#possible-future-improvements)

---

## Project Objectives

- Build a simple, working tool that **automatically** checks passwords against common attack methods (brute force and dictionary attacks).
- Give users **clear, specific feedback** so they know exactly how to make a password stronger.
- Practice good coding habits: readable code, comments, small functions, and automated tests.

## Features

| Feature | What it does |
|---|---|
| **Basic rule checks** | Checks length and whether the password has uppercase letters, lowercase letters, numbers, and symbols. |
| **Common password check** | Compares the password to a list of commonly used passwords. It also catches simple disguises such as `P@ssw0rd` (look-alike symbols) and `summer2024!` (a common word plus numbers on the end). |
| **Pattern detection** | Flags repeated characters (`aaa`), sequences (`abcd`, `1234`, `4321`), and keyboard patterns (`qwerty`, `asdf`). |
| **Scoring and rating** | Combines all checks into a score from 0 to 100 and a rating: **Weak**, **Moderate**, or **Strong**. |
| **Improvement tips** | Gives specific advice such as "Add a symbol" or "Avoid a keyboard pattern." |
| **Crack-time estimate** | Gives a rough estimate of how long a brute-force attack would take. |
| **Two modes** | *Interactive mode* for checking one password at a time (typing is hidden), and *batch mode* for checking a whole file of passwords at once. |

## Project Files

```
password-strength-analyzer/
├── password_analyzer.py        # The main program
├── common_passwords.txt        # List of common passwords (one per line)
├── sample_passwords.txt        # Example passwords for trying batch mode
├── test_password_analyzer.py   # Automated tests
└── README.md                   # This file
```

## Prerequisites and Dependencies

- **Python 3.8 or newer.** Check your version with `python --version` (or `python3 --version`).
- **No extra libraries are needed.** The tool only uses modules that come with Python (`argparse`, `getpass`, `re`, `string`, `pathlib`), so there is nothing to install with `pip`.
- Any terminal will work (Windows Command Prompt or PowerShell, macOS Terminal, or Linux shell).

## Setup and Running the Tool

1. **Download or copy** the project folder to your computer.
2. **Open a terminal** and move into the folder:
   ```bash
   cd password-strength-analyzer
   ```
3. **Run the tool** in one of two ways:

### Interactive mode (one password at a time)

```bash
python password_analyzer.py
```

Type a password and press Enter. What you type is **hidden** (like a login screen), so nothing appears as you type. This is normal. Type `quit` to exit.

### Batch mode (check a whole file)

```bash
python password_analyzer.py --file sample_passwords.txt
```

The file should have **one password per line**. The tool prints a table with a score, rating, and crack-time estimate for each one, plus a summary at the end.

> **Note:** On some systems the command is `python3` instead of `python`.

## Example Output

**Interactive mode** with the password `Tr0ub4dor&3`:

```
==================================================
  Rating: Moderate   (Score: 67/100)
==================================================
  Length:               11 characters
  Uppercase letters:    Yes
  Lowercase letters:    Yes
  Numbers:              Yes
  Symbols:              Yes
  On common list:       No
  Weak patterns found:  None
  Estimated crack time: thousands of years

  Suggestions:
    - Aim for 12 or more characters for better protection.
```

**Batch mode** with `sample_passwords.txt`:

```
Password                 Score  Rating    Crack time
----------------------------------------------------------------------
password123                 10  Weak      instantly (it is on common password lists)
P@ssw0rd                    10  Weak      instantly (it is on common password lists)
qwerty                       0  Weak      instantly (it is on common password lists)
abc123                      10  Weak      instantly (it is on common password lists)
Summer2024                  10  Weak      instantly (it is on common password lists)
aaaaaa1!                    25  Weak      6 hours
Tr0ub4dor&3                 67  Moderate  thousands of years
abcd1234XYZ!                65  Moderate  thousands of years
correcthorsebatterysta      70  Strong    over a trillion years
xK9#mLp2$vQz7!Rt           100  Strong    over a trillion years
Gators!2024                 10  Weak      instantly (it is on common password lists)
----------------------------------------------------------------------
Checked 11 passwords: 7 weak, 2 moderate, 2 strong
```

## How the Scoring Works

Every password starts at zero and earns or loses points. The final score is kept between 0 and 100.

| Rule | Points |
|---|---|
| Length | +2.5 per character, up to 16 characters (maximum +40) |
| Variety | +10 for each type used: lowercase, uppercase, numbers, symbols (maximum +40) |
| Length bonus | +20 if the password is 12 characters or longer |
| Weak patterns | -25 for each type of pattern found (repeats, sequences, keyboard runs) |
| Common password | The score can never be higher than 10 |

**Ratings:**

- **Weak:** below 40
- **Moderate:** 40 to 69
- **Strong:** 70 or higher

All of these numbers are stored as named constants at the top of `password_analyzer.py`, so they are easy to find and change.

### How the crack-time estimate works

1. Count how many different characters could be used in each position (for example, 26 for lowercase only, 94 if all four types are used).
2. Work out the total number of possible combinations: `pool size ^ length`.
3. An attacker finds the password after trying about half of them on average.
4. Divide by an assumed attacker speed of **10 billion guesses per second** (a fast offline attack).

## How the Code Is Organized

The program is one file, `password_analyzer.py`, split into small functions that each do one job:

| Function | Job |
|---|---|
| `load_common_passwords()` | Reads the common-password file into a fast-lookup set |
| `check_character_types()` | Finds which kinds of characters are used |
| `is_common_password()` | Checks the common list, including look-alike symbols and trailing numbers |
| `contains_run()` | Helper that finds runs like `abcd` or `qwer` (forwards or backwards) |
| `find_patterns()` | Finds repeated characters, sequences, and keyboard patterns |
| `calculate_score()` | Turns all the findings into a 0-100 score |
| `get_rating()` | Turns the score into Weak, Moderate, or Strong |
| `estimate_crack_time()` / `format_duration()` | Estimates and formats the brute-force time |
| `generate_suggestions()` | Builds the list of improvement tips |
| `analyze_password()` | Runs every check and returns the results together |
| `print_report()` | Prints one result in a readable format |
| `run_interactive()` / `run_batch()` | The two ways to use the tool |
| `main()` | Reads command-line options and starts the right mode |

## Running the Tests

The project includes automated tests that confirm each check works. Run them from the project folder:

```bash
python -m unittest test_password_analyzer.py -v
```

You should see `OK` at the end. If you change the code, run the tests again to make sure nothing broke.

## Security Automation Connection

Checking passwords by hand is slow and inconsistent. This tool automates the process by applying the **same security rules every time** and giving instant results. Because the logic lives in functions, it can be reused:

- Audit a whole list of passwords at once with batch mode.
- Import `analyze_password()` into another script, for example a sign-up form that rejects weak passwords automatically.
- Run it as a step in a larger security workflow or script.

This supports good security practice by reducing human error and enforcing a password standard consistently.

## Limitations

- **The common-password list is small** (about 150 entries) so the project stays easy to review. A larger list catches more. To improve it, replace `common_passwords.txt` with a bigger public list (for example, a "top 10,000 passwords" list), using one lowercase password per line. No code changes are needed.
- **The crack-time number is a rough estimate.** Real attackers use smarter methods than pure guessing, and the estimate can be too optimistic for passwords with patterns (for example, `aaaaaa1!`).
- **It does not check whether a password was exposed in a specific data breach.**
- **Long all-lowercase passphrases** can score as Strong because of their length. That is reasonable, but the tool will still suggest adding other character types.
- **Batch mode prints the passwords it checks** to the screen, so only use it with files you are comfortable displaying, and do not use real passwords in shared spaces. Avoid typing real passwords into any tool you do not trust.

## Possible Future Improvements

- Use a larger common-password list.
- Add a passphrase generator that suggests strong, memorable replacements.
- Add a simple graphical interface.
- Check for personal information (such as names or birthdays) inside the password.
- Export batch results to a CSV file.
