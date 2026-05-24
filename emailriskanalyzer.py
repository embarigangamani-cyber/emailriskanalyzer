import re

def analyze_email(email_text):
    risk_score = 0
    reasons = []

    # Suspicious keywords
    suspicious_words = [
        "urgent",
        "click here",
        "verify account",
        "update password",
        "bank details",
        "send otp",
        "send password",
        "limited time",
        "act now",
        "confirm immediately"
    ]

    # Check for suspicious words
    for word in suspicious_words:
        if word.lower() in email_text.lower():
            risk_score += 1
            reasons.append(f"Suspicious phrase found: '{word}'")

    # Check for links
    links = re.findall(r'https?://\S+|www\.\S+', email_text)

    if links:
        for link in links:
            if not ("google.com" in link or "microsoft.com" in link):
                risk_score += 1
                reasons.append(f"Unknown link detected: {link}")

    # Sensitive data requests
    sensitive_terms = [
        "password",
        "credit card",
        "bank account",
        "otp",
        "pin"
    ]

    for term in sensitive_terms:
        if term.lower() in email_text.lower():
            risk_score += 1
            reasons.append(f"Sensitive information request: '{term}'")

    # Final result
    print("\n--- Email Analysis Result ---")

    if risk_score >= 3:
        print("Status: HIGH RISK")
    elif risk_score >= 1:
        print("Status: SUSPICIOUS")
    else:
        print("Status: SAFE")

    print("\nReasons:")
    if reasons:
        for reason in reasons:
            print("-", reason)
    else:
        print("No suspicious activity detected.")


# User input
email = input("Paste email content here:\n")

analyze_email(email)
