# Points added to the risk score for each problem
STRENGTH_POINTS = {"Weak": 40, "Moderate": 20, "Strong": 0}
NO_MFA_POINTS = 25
REUSE_POINTS = 20
WEAK_RECOVERY_POINTS = 10
NO_ALERTS_POINTS = 5


def risk_category(score):
    """Convert a 0-100 score into a category."""
    if score >= 75:
        return "Critical"
    if score >= 50:
        return "High"
    if score >= 25:
        return "Medium"
    return "Low"


def assess_account(strength, mfa_enabled, reuses_password,
                   recovery_secure, alerts_enabled):
    """Combine password strength and the checklist answers.

    strength: "Weak", "Moderate" or "Strong" (from analyzer.py)
    The other four are True/False answers from the checklist.
    """
    issues = []  # each item: (problem, points, advice)

    if strength != "Strong":
        issues.append((f"Password strength is {strength}",
                       STRENGTH_POINTS[strength],
                       "Use a long, unique password or passphrase."))
    if not mfa_enabled:
        issues.append(("MFA is not enabled", NO_MFA_POINTS,
                       "Turn on multi-factor authentication."))
    if reuses_password:
        issues.append(("Password is reused", REUSE_POINTS,
                       "Use a different password for every account."))
    if not recovery_secure:
        issues.append(("Recovery options are weak", WEAK_RECOVERY_POINTS,
                       "Keep recovery email/phone up to date and secure."))
    if not alerts_enabled:
        issues.append(("Login alerts are off", NO_ALERTS_POINTS,
                       "Turn on alerts for new logins."))

    score = sum(points for _, points, _ in issues)
    return {
        "score": score,
        "category": risk_category(score),
        "issues": issues,
    }