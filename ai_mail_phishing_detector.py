import tkinter as tk
from tkinter import scrolledtext


def build_system_instructions() -> str:
    """
    ההנחיות (Prompt) ל-AI – זה החלק החשוב במטלה.
    אם תרצו לחבר מודל אמיתי (OpenAI, Ollama וכד'), אפשר להשתמש בטקסט הזה
    כהודעת system ולשלוח את גוף המייל כהודעת user.
    """
    system_instructions = """
You are an AI Email Security Analyst.

Your job:
1. Read the full email (subject + body).
2. Decide if the email is:
   - "MALICIOUS PHISHING"
   - "SUSPICIOUS"
   - "LIKELY SAFE / LEGITIMATE"

3. Look especially for:
   - URGENCY and PRESSURE:
     * Words like "urgent", "immediately", "within 24 hours", "account will be suspended",
       "last chance", "final warning".
   - REQUEST FOR SENSITIVE DATA:
     * Asking to log in, enter password, credit card number, bank details, ID, one-time code, etc.
   - SUSPICIOUS LINKS:
     * Links that do not match the real company domain.
     * "http://" instead of "https://".
     * Random domains that look like the company but are slightly different.
   - PSYCHOLOGICAL MANIPULATION:
     * Using fear, threats, or anxiety ("unauthorized login from a foreign country",
       "your money will be lost", "legal action").
   - TECHNICAL OR LANGUAGE RED FLAGS:
     * Grammar/spelling mistakes, strange wording, weird formatting, or mixed languages.

4. Also detect signs that an email is probably SAFE:
   - Neutral / informative tone, no urgency or threats.
   - No request to click on a login link or type sensitive information.
   - References to an official website without pressure.
   - Standard newsletter style (updates, webinars, etc.).

Your output MUST have the following format in English:

Final Verdict: <ONE OF: MALICIOUS PHISHING / SUSPICIOUS / LIKELY SAFE>
Confidence (0-100): <number>

Key Evidence:
- <short bullet explaining the most important reason>
- <another bullet>
- <another bullet>

Security Tips for the User:
- <one practical tip related to this specific email>
- <another practical tip>
- <one general anti-phishing tip>

Be concise but clear. Do NOT invent links or data that do not appear in the email.
"""
    return system_instructions.strip()


def analyze_email_with_simple_ai(email_text: str) -> str:
    """
    "AI" סימולטיבי: משתמש בחוקים פשוטים כדי לחקות את הניתוח של המודל
    לפי ההנחיות ב-Prompt.
    אם תרצו – אפשר להחליף את הפונקציה הזו בקריאה אמיתית למודל שפה.
    """
    text = (email_text or "").lower()

    # --- בדיקת דגלים אדומים (Red Flags) ---
    red_flags = []
    safe_signals = []

    # דחיפות ואיומים
    urgency_keywords = [
        "urgent",
        "immediately",
        "24 hours",
        "24hrs",
        "within 24",
        "permanent suspension",
        "your account will be disabled",
        "last chance",
        "final warning",
        "temporarily restricted",
        "unauthorized login",
        "unusual login",
    ]
    if any(k in text for k in urgency_keywords):
        red_flags.append("Strong sense of urgency / threat to the account.")

    # בקשה לפעולה רגישת-מידע
    sensitive_action_keywords = [
        "verify your identity",
        "verify your account",
        "login to your account",
        "log in to your account",
        "update your account",
        "confirm your password",
        "confirm your credentials",
        "click the secure link",
        "click the link below",
    ]
    if any(k in text for k in sensitive_action_keywords):
        red_flags.append("Asks the user to log in / verify identity via a link.")

    # לינקים חשודים
    if "http://" in text:
        red_flags.append("Uses http:// (not https://) – common in phishing emails.")

    if "http" in text and "bank" in text and "globalbank.com" not in text:
        # דוגמה: מייל בנק עם דומיין לא רשמי
        red_flags.append("Link domain does not match a known official bank domain.")

    # טון של ניוזלטר / עדכון רגוע
    if "newsletter" in text or "webinar" in text or "community project" in text:
        safe_signals.append("Looks like a general newsletter / community update.")

    if "no action is required" in text or "no action required" in text:
        safe_signals.append("Email explicitly says that no action is required.")

    if "happy new year" in text or "best regards" in text:
        safe_signals.append("Polite, neutral greeting and closing – typical for legitimate mail.")

    # --- חישוב "ציון סיכון" ---
    red_count = len(red_flags)
    safe_count = len(safe_signals)

    # בסיס לציון – מספר הדגלים האדומים
    risk_score = min(100, red_count * 25 + 10)

    # אם יש הרבה אותות בטוחים, נוריד סיכון
    if safe_count >= 2 and red_count == 0:
        risk_score = 5
    elif safe_count >= 2 and red_count == 1:
        risk_score = max(20, risk_score - 30)

    # קביעה סופית
    if red_count >= 3:
        verdict = "MALICIOUS PHISHING"
    elif red_count >= 1:
        verdict = "SUSPICIOUS"
    else:
        verdict = "LIKELY SAFE"

    # כיוונון: אם יש כמעט רק אותות בטוחים
    if safe_count >= 2 and red_count == 0:
        verdict = "LIKELY SAFE"

    # --- בניית טקסט מפורט לתצוגה ---
    lines = []
    lines.append("Analyzing content... (Simulated AI based on prompt)\n")
    lines.append("=== System Prompt (Summary) ===")
    lines.append("You are an AI Email Security Analyst detecting phishing vs safe emails.")
    lines.append("")
    lines.append(f"Final Verdict: {verdict}")
    lines.append(f"Confidence (0-100): {risk_score}")
    lines.append("")
    lines.append("Key Evidence:")

    if red_flags:
        for rf in red_flags:
            lines.append(f"- {rf}")
    else:
        lines.append("- No typical phishing red flags (urgency, threats, login links) were detected.")

    if safe_signals:
        lines.append("")
        lines.append("Signals that the email may be legitimate:")
        for s in safe_signals:
            lines.append(f"- {s}")

    # טיפים למשתמש
    lines.append("")
    lines.append("Security Tips for the User:")
    if verdict == "MALICIOUS PHISHING":
        lines.append("- Do NOT click on any links or download attachments from this email.")
        lines.append("- Access your account ONLY by typing the official website address in your browser.")
        lines.append("- Report this email to your security / IT team or to the provider as phishing.")
    elif verdict == "SUSPICIOUS":
        lines.append("- Be careful: verify the sender address and domain before clicking anything.")
        lines.append("- When in doubt, contact the organization using a phone number or website you trust.")
        lines.append("- Never provide passwords or codes in reply to an email.")
    else:  # LIKELY SAFE
        lines.append("- This email looks safe, but always double-check links before clicking.")
        lines.append("- Be cautious of future emails that look similar but ask for login or payment details.")
        lines.append("- Keep your email client and antivirus updated.")

    return "\n".join(lines)


class MailPhishingGUI:
    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title("AI Email Phishing Detector")

        # --- תווית עליונה ---
        label_top = tk.Label(root, text="Paste Email (Subject + Body) Below:",
                             font=("Arial", 12, "bold"))
        label_top.pack(pady=(10, 2))

        # --- תיבת טקסט עליונה – תוכן המייל ---
        self.email_text = scrolledtext.ScrolledText(root, wrap=tk.WORD, height=12, width=90)
        self.email_text.pack(padx=10, pady=(0, 10), fill=tk.BOTH, expand=False)

        # --- כפתור הרצה ---
        analyze_button = tk.Button(root,
                                   text="Run Phishing Forensic Analysis",
                                   font=("Arial", 11, "bold"),
                                   command=self.run_analysis)
        analyze_button.pack(pady=5)

        # --- תווית תחתונה ---
        label_bottom = tk.Label(root, text="Detailed Forensic Analysis (AI Output):",
                                font=("Arial", 11))
        label_bottom.pack(pady=(10, 2))

        # --- תיבת טקסט תחתונה – תוצאות ---
        self.output_text = scrolledtext.ScrolledText(root, wrap=tk.WORD, height=15, width=90)
        self.output_text.pack(padx=10, pady=(0, 10), fill=tk.BOTH, expand=True)

        # אפשרות: לשמור גם את ה-Prompt המלא להצגה/בדיקה
        self.system_prompt = build_system_instructions()

    def run_analysis(self):
        email_content = self.email_text.get("1.0", tk.END).strip()

        if not email_content:
            result = "Please paste an email (subject + body) in the upper box before running analysis."
        else:
            result = analyze_email_with_simple_ai(email_content)

        self.output_text.delete("1.0", tk.END)
        self.output_text.insert(tk.END, result)


def main():
    root = tk.Tk()
    app = MailPhishingGUI(root)
    root.mainloop()


if __name__ == "__main__":
    main()
