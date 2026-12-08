"""Password Strength Analyzer and Policy Auditor core modules."""

MAX_PASSWORD_LENGTH = 128


def validate_password_input(password):
    """Return an error message for invalid input, or None when the input is usable."""
    if password is None or password == "":
        return "Please enter a password to analyze."
    if not isinstance(password, str):
        return "Password input must be text."
    if len(password) > MAX_PASSWORD_LENGTH:
        return f"Password is too long to analyze (maximum {MAX_PASSWORD_LENGTH} characters)."
    return None
