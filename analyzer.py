import re
from pathlib import Path

# Path to the weak password list
COMMON_FILE = Path(__file__).parent / "data" / "common_passwords.txt"


def load_common_passwords():
    """Read the weak password list into a set (lowercase)."""
    with open(COMMON_FILE, encoding="utf-8") as f:
        return {line.strip().lower() for line in f if line.strip()}


def has_repeated_chars(pw, n=3):
    """True if the same character appears n times in a row (aaa, 111)."""
    return re.search(r"(.)\1{%d,}" % (n - 1), pw) is not None


def has_sequence(pw, n=4):
    """True if there is a run like abcd or 4321."""
    p = pw.lower()
    for i in range(len(p) - n + 1):
        codes = [ord(c) for c in p[i:i + n]]
        steps = {codes[j + 1] - codes[j] for j in range(n - 1)}
        if steps == {1} or steps == {-1}:
            return True
    return False


def analyze_password(pw):
    """Check the password and return the results."""
    common = load_common_passwords()
    findings = []  # each item: (problem, points, advice)

    # Character checks (regex)
    has_lower = bool(re.search(r"[a-z]", pw))
    has_upper = bool(re.search(r"[A-Z]", pw))
    has_digit = bool(re.search(r"\d", pw))
    has_special = bool(re.search(r"[^A-Za-z0-9]", pw))
    variety = sum([has_lower, has_upper, has_digit, has_special])

    # Length
    if len(pw) < 8:
        findings.append(("Very short password", 25, "Use at least 12 characters."))
    elif len(pw) < 12:
        findings.append(("Short password", 12, "Use at least 12 characters."))

    # Variety
    if variety < 3:
        findings.append(("Low character variety", 10,
                         "Mix uppercase, lowercase, numbers and symbols."))

    # Weak list
    if pw.lower() in common:
        findings.append(("Common password", 35, "Never use well-known passwords."))

    # Patterns
    if has_repeated_chars(pw):
        findings.append(("Repeated characters", 8, "Avoid runs like 'aaa' or '111'."))
    if has_sequence(pw):
        findings.append(("Sequential pattern", 8, "Avoid runs like 'abcd' or '1234'."))

    return {
        "length": len(pw),
        "has_lower": has_lower,
        "has_upper": has_upper,
        "has_digit": has_digit,
        "has_special": has_special,
        "findings": findings,
        "category": strength_category(findings),
    }


def strength_category(findings):
    """Add up the points and give a category."""
    penalty = sum(points for _, points, _ in findings)
    if penalty >= 35:
        return "Weak"
    if penalty >= 15:
        return "Moderate"
    return "Strong"