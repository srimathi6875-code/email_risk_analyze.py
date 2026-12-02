import re
from urllib.parse import urlparse


class EmailRiskAnalyzer:

    def __init__(self):
        # High-risk keywords commonly used in phishing and social engineering
        self.urgent_keywords = [
            "urgent",
            "immediately",
            "verify your account",
            "suspended",
            "unauthorized access",
            "password expired",
            "click here",
            "wire transfer",
            "invoice overdue",
            "lottery",
            "winner",
            "action required",
            "security alert",
        ]
        # Free email domains often abused when impersonating businesses
        self.free_email_domains = {
            "gmail.com",
            "yahoo.com",
            "hotmail.com",
            "outlook.com",
            "aol.com",
            "protonmail.com",
        }
        # Suspicious top-level domains frequently seen in spam/phishing
        self.suspicious_tlds = (
            ".xyz",
            ".top",
            ".tk",
            ".ml",
            ".ga",
            ".cf",
            ".gq",
            ".work",
            ".click",
        )
        # Dangerous file extensions
        self.risky_extensions = (
            ".exe",
            ".scr",
            ".bat",
            ".cmd",
            ".js",
            ".vbs",
            ".iso",
            ".zip",
            ".rar",
        )

    def analyze(self, sender, subject, body, attachments=None):
        attachments = attachments or []
        score = 0
        flags = []

        # 1. Analyze Sender Domain
        sender_domain = sender.split("@")[-1].lower().strip()
        if sender_domain.endswith(self.suspicious_tlds):
            score += 30
            flags.append(f"Suspicious sender TLD: {sender_domain}")

        # Check for corporate impersonation via free webmail
        impersonated_brands = [
            "bank",
            "paypal",
            "support",
            "admin",
            "security",
            "microsoft",
            "google",
            "hdfc",
            "icici",
            "sbi",
        ]
        if sender_domain in self.free_email_domains and any(
            brand in sender.lower() for brand in impersonated_brands
        ):
            score += 35
            flags.append(
                "Possible brand impersonation using a free email provider."
            )

        # 2. Analyze Subject & Body for Urgency / Social Engineering
        combined_text = f"{subject} {body}".lower()
        matched_keywords = [
            kw for kw in self.urgent_keywords if kw in combined_text
        ]
        if matched_keywords:
            points = min(len(matched_keywords) * 10, 30)
            score += points
            flags.append(
                f"Urgent/phishing keywords found: {', '.join(matched_keywords)}"
            )

        # 3. Extract and Inspect URLs in Body
        urls = re.findall(r"https?://[^\s<>\"']+", body)
        for url in urls:
            parsed = urlparse(url)
            domain = parsed.netloc.lower()

            # Check for raw IP address instead of a domain name
            if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", domain.split(":")[0]):
                score += 40
                flags.append(f"URL uses a raw IP address: {url}")

            # Check for suspicious TLDs in links
            if domain.endswith(self.suspicious_tlds):
                score += 25
                flags.append(f"Link points to suspicious TLD: {domain}")

            # Check for unencrypted HTTP links
            if parsed.scheme == "http":
                score += 10
                flags.append(f"Insecure HTTP link detected: {url}")

        # 4. Inspect Attachments
        for file in attachments:
            if file.lower().endswith(self.risky_extensions):
                score += 40
                flags.append(f"High-risk attachment type: {file}")

        # Cap score at 100 and determine risk level
        score = min(score, 100)
        if score >= 60:
            risk_level = "HIGH RISK"
        elif score >= 30:
            risk_level = "MEDIUM RISK"
        else:
            risk_level = "LOW RISK"

        return {"risk_level": risk_level, "risk_score": score, "flags": flags}


# --- Example Usage ---
if __name__ == "__main__":
    analyzer = EmailRiskAnalyzer()

    sample_email = {
        "sender": "hdfc-security-alert@gmail.com",
        "subject": "URGENT: Your account has been suspended!",
        "body": "Dear Customer, unauthorized access was detected. Verify your account immediately at http://192.168.1.45/login or open the attached form.",
        "attachments": ["verification_form.exe"],
    }

    result = analyzer.analyze(**sample_email)
    print(f"Risk Level : {result['risk_level']} ({result['risk_score']}/100)")
    print("Flags Detected:")
    for flag in result["flags"]:
        print(f" - {flag}")
