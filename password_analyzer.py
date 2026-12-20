
import tkinter as tk
from tkinter import ttk, messagebox
import string
import math
import secrets
import hashlib
import urllib.request
import urllib.error
import sqlite3
import json
import datetime
import threading
import sys
import unittest


# ============================================================
# CONFIGURATION
# ============================================================

DATABASE_NAME = "password_history.db"
REPORT_NAME = "password_security_report.txt"


# ============================================================
# PASSWORD PATTERN DETECTION
# ============================================================

COMMON_PASSWORDS = [
    "password", "123456", "12345678", "admin",
    "qwerty", "password123", "welcome",
    "letmein", "iloveyou", "abc123"
]

PREDICTABLE_PATTERNS = [
    "password123", "password123!", "qwerty123",
    "abcdef123", "admin123", "welcome123"
]

KEYBOARD_PATTERNS = [
    "qwerty", "asdf", "zxcv", "1234",
    "4321", "qaz", "wsx"
]


def detect_weak_patterns(password):

    warnings = []
    lower_password = password.lower()

    if any(p in lower_password for p in PREDICTABLE_PATTERNS):
        warnings.append("Contains a predictable password pattern.")

    if any(p in lower_password for p in KEYBOARD_PATTERNS):
        warnings.append("Contains a keyboard or number sequence.")

    if any(
        str(i) + str(i + 1) + str(i + 2) in lower_password
        for i in range(1, 8)
    ):
        warnings.append("Contains an ascending number sequence.")

    if any(
        str(i) + str(i - 1) + str(i - 2) in lower_password
        for i in range(3, 10)
    ):
        warnings.append("Contains a descending number sequence.")

    if any(char * 3 in password for char in set(password)):
        warnings.append("Contains three or more repeated characters.")

    if " " in password:
        warnings.append(
            "Contains spaces. Avoid predictable passphrases."
        )

    # Check for repeated substrings.
    for size in range(2, len(password) // 2 + 1):
        found = False

        for start in range(len(password) - size * 2 + 1):
            part = password[start:start + size]

            if part in password[start + size:]:
                warnings.append("Contains a repeated character pattern.")
                found = True
                break

        if found:
            break

    return list(dict.fromkeys(warnings))


# ============================================================
# PASSWORD STRENGTH ANALYZER
# ============================================================

def analyze_password(password):

    if not password:
        raise ValueError("Password cannot be empty.")

    length = len(password)

    has_lowercase = any(c.islower() for c in password)
    has_uppercase = any(c.isupper() for c in password)
    has_number = any(c.isdigit() for c in password)
    has_special = any(c in string.punctuation for c in password)

    score = 0

    # Length score
    if length >= 16:
        score += 40
    elif length >= 12:
        score += 30
    elif length >= 8:
        score += 20
    else:
        score += 5

    # Character variety
    score += 10 if has_lowercase else 0
    score += 10 if has_uppercase else 0
    score += 10 if has_number else 0
    score += 10 if has_special else 0

    suggestions = []

    if length < 12:
        suggestions.append("Use at least 12 characters.")

    if not has_lowercase:
        suggestions.append("Include lowercase letters.")

    if not has_uppercase:
        suggestions.append("Include uppercase letters.")

    if not has_number:
        suggestions.append("Include numbers.")

    if not has_special:
        suggestions.append("Include special characters.")

    lower_password = password.lower()

    if lower_password in COMMON_PASSWORDS:
        score = 0
        suggestions.append("Avoid commonly used passwords.")

    if any(p in lower_password for p in PREDICTABLE_PATTERNS):
        score -= 20
        suggestions.append("Avoid predictable password combinations.")

    if any(
        p in lower_password
        for p in [
            "123", "234", "345", "456", "567",
            "678", "789", "abc", "bcd", "cde",
            "def", "qwerty"
        ]
    ):
        score -= 15
        suggestions.append("Avoid predictable sequences.")

    warnings = detect_weak_patterns(password)

    for warning in warnings:
        suggestions.append(warning)
        score -= 5

    score = max(0, min(score, 100))

    # Theoretical entropy estimation
    pool = 0

    if has_lowercase:
        pool += 26
    if has_uppercase:
        pool += 26
    if has_number:
        pool += 10
    if has_special:
        pool += len(string.punctuation)

    entropy = length * math.log2(pool) if pool else 0

    if score >= 80:
        strength = "VERY STRONG"
    elif score >= 60:
        strength = "STRONG"
    elif score >= 40:
        strength = "MODERATE"
    else:
        strength = "WEAK"

    if not suggestions:
        suggestions.append("Good password structure. Keep it unique.")

    return {
        "length": length,
        "score": score,
        "entropy": round(entropy, 2),
        "lowercase": has_lowercase,
        "uppercase": has_uppercase,
        "numbers": has_number,
        "special": has_special,
        "strength": strength,
        "suggestions": list(dict.fromkeys(suggestions))
    }


# ============================================================
# SECURE PASSWORD GENERATOR
# ============================================================

def generate_password(
    length=16,
    use_lowercase=True,
    use_uppercase=True,
    use_numbers=True,
    use_special=True
):

    if length < 12 or length > 64:
        raise ValueError("Password length must be between 12 and 64.")

    character_sets = []

    if use_lowercase:
        character_sets.append(string.ascii_lowercase)

    if use_uppercase:
        character_sets.append(string.ascii_uppercase)

    if use_numbers:
        character_sets.append(string.digits)

    if use_special:
        character_sets.append(string.punctuation)

    if not character_sets:
        raise ValueError("Select at least one character category.")

    if length < len(character_sets):
        raise ValueError("Password length is too short.")

    password_characters = [
        secrets.choice(characters)
        for characters in character_sets
    ]

    all_characters = "".join(character_sets)

    for _ in range(length - len(password_characters)):
        password_characters.append(
            secrets.choice(all_characters)
        )

    secrets.SystemRandom().shuffle(password_characters)

    return "".join(password_characters)


# ============================================================
# PASSWORD BREACH DETECTION
# ============================================================

def check_password_breach(password):

    sha1_hash = hashlib.sha1(
        password.encode("utf-8")
    ).hexdigest().upper()

    prefix = sha1_hash[:5]
    suffix = sha1_hash[5:]

    url = "https://api.pwnedpasswords.com/range/" + prefix

    request = urllib.request.Request(
        url,
        headers={
            "User-Agent": "SecureCheck-Educational-Project",
            "Add-Padding": "true"
        }
    )

    with urllib.request.urlopen(request, timeout=15) as response:
        results = response.read().decode("utf-8")

    for line in results.splitlines():

        returned_suffix, count = line.split(":", 1)

        if returned_suffix.upper() == suffix:
            return int(count)

    return 0


# ============================================================
# DATABASE INTEGRATION
# ============================================================

def initialize_database():

    connection = sqlite3.connect(DATABASE_NAME)
    cursor = connection.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS password_analysis (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            date_time TEXT,
            password_length INTEGER,
            score INTEGER,
            strength TEXT,
            entropy REAL,
            lowercase INTEGER,
            uppercase INTEGER,
            numbers INTEGER,
            special INTEGER,
            suggestions TEXT,
            breach_count INTEGER
        )
    """)

    connection.commit()
    connection.close()


def save_analysis(results, breach_count=None):

    connection = sqlite3.connect(DATABASE_NAME)
    cursor = connection.cursor()

    cursor.execute("""
        INSERT INTO password_analysis (
            date_time,
            password_length,
            score,
            strength,
            entropy,
            lowercase,
            uppercase,
            numbers,
            special,
            suggestions,
            breach_count
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        results["length"],
        results["score"],
        results["strength"],
        results["entropy"],
        int(results["lowercase"]),
        int(results["uppercase"]),
        int(results["numbers"]),
        int(results["special"]),
        json.dumps(results["suggestions"]),
        breach_count
    ))

    connection.commit()
    connection.close()


def get_history():

    connection = sqlite3.connect(DATABASE_NAME)
    cursor = connection.cursor()

    cursor.execute("""
        SELECT date_time, password_length, score,
               strength, breach_count
        FROM password_analysis
        ORDER BY id DESC
        LIMIT 50
    """)

    records = cursor.fetchall()

    connection.close()

    return records


# ============================================================
# SECURITY REPORT
# ============================================================

def generate_report(results, breach_count=None):

    report = [
        "PASSWORD SECURITY ANALYSIS REPORT",
        "=" * 45,
        "Date: " + datetime.datetime.now().strftime(
            "%Y-%m-%d %H:%M:%S"
        ),
        "",
        "ANALYSIS RESULTS",
        "-" * 30,
        f"Password Length: {results['length']}",
        f"Strength Score: {results['score']}/100",
        f"Strength Level: {results['strength']}",
        f"Estimated Entropy: {results['entropy']} bits",
        "",
        "CHARACTER CATEGORIES",
        f"Lowercase: {results['lowercase']}",
        f"Uppercase: {results['uppercase']}",
        f"Numbers: {results['numbers']}",
        f"Special Characters: {results['special']}",
        "",
        "BREACH CHECK"
    ]

    if breach_count is None:
        report.append("Breach check was not performed.")
    elif breach_count == 0:
        report.append("No match found in checked breach database.")
    else:
        report.append(
            f"Password appeared {breach_count:,} times in breach data."
        )

    report.extend([
        "",
        "RECOMMENDATIONS"
    ])

    for suggestion in results["suggestions"]:
        report.append("- " + suggestion)

    report.extend([
        "",
        "SECURITY NOTE",
        "The actual password is not included in this report.",
        "The score and entropy are educational estimates."
    ])

    try:
        with open(REPORT_NAME, "w", encoding="utf-8") as file:
            file.write("\n".join(report))

        return REPORT_NAME

    except OSError as error:
        raise OSError(f"Could not create report: {error}")


# ============================================================
# UNIT TESTS
# ============================================================

class PasswordAnalyzerTests(unittest.TestCase):

    def test_empty_password(self):
        with self.assertRaises(ValueError):
            analyze_password("")

    def test_weak_password(self):
        result = analyze_password("password")
        self.assertEqual(result["strength"], "WEAK")

    def test_long_password(self):
        result = analyze_password("Abcdef!1234567890")
        self.assertGreaterEqual(result["length"], 16)

    def test_generator_length(self):
        password = generate_password(16)
        self.assertEqual(len(password), 16)

    def test_generator_character_types(self):
        password = generate_password(16)

        self.assertTrue(any(c.islower() for c in password))
        self.assertTrue(any(c.isupper() for c in password))
        self.assertTrue(any(c.isdigit() for c in password))
        self.assertTrue(any(c in string.punctuation for c in password))

    def test_generator_minimum_length(self):
        with self.assertRaises(ValueError):
            generate_password(8)


# ============================================================
# PROFESSIONAL GUI APPLICATION
# ============================================================

class PasswordAnalyzerApp:

    def __init__(self, root):

        self.root = root
        self.root.title("SecureCheck | Password Analyzer")
        self.root.geometry("950x820")
        self.root.minsize(760, 680)
        self.root.configure(bg="#0B1220")

        self.last_results = None
        self.last_breach_count = None

        self.setup_styles()
        initialize_database()
        self.create_interface()

    # --------------------------------------------------------
    # GUI STYLES
    # --------------------------------------------------------

    def setup_styles(self):

        style = ttk.Style()
        style.theme_use("clam")

        style.configure(
            "TFrame",
            background="#111C30"
        )

        style.configure(
            "TLabel",
            background="#111C30",
            foreground="#E5EAF3",
            font=("Segoe UI", 10)
        )

        style.configure(
            "Title.TLabel",
            background="#0B1220",
            foreground="#FFFFFF",
            font=("Segoe UI", 24, "bold")
        )

        style.configure(
            "Subtitle.TLabel",
            background="#0B1220",
            foreground="#94A3B8",
            font=("Segoe UI", 10)
        )

        style.configure(
            "CardTitle.TLabel",
            background="#111C30",
            foreground="#FFFFFF",
            font=("Segoe UI", 13, "bold")
        )

        style.configure(
            "TButton",
            font=("Segoe UI", 9, "bold"),
            padding=(12, 9),
            background="#2563EB",
            foreground="#FFFFFF",
            borderwidth=0
        )

        style.map(
            "TButton",
            background=[("active", "#1D4ED8")],
            foreground=[("active", "#FFFFFF")]
        )

        style.configure(
            "Secondary.TButton",
            background="#26364F",
            foreground="#E5EAF3"
        )

        style.map(
            "Secondary.TButton",
            background=[("active", "#354967")]
        )

        style.configure(
            "Horizontal.TProgressbar",
            troughcolor="#26364F",
            background="#22C55E",
            bordercolor="#26364F",
            lightcolor="#22C55E",
            darkcolor="#22C55E"
        )

        style.configure(
            "TCheckbutton",
            background="#111C30",
            foreground="#CBD5E1",
            font=("Segoe UI", 9)
        )

        style.map(
            "TCheckbutton",
            background=[("active", "#111C30")],
            foreground=[("active", "#FFFFFF")]
        )

    # --------------------------------------------------------
    # MAIN INTERFACE
    # --------------------------------------------------------

    def create_interface(self):

        main = tk.Frame(
            self.root,
            bg="#0B1220"
        )
        main.pack(fill="both", expand=True, padx=28, pady=22)

        # Header
        header = tk.Frame(main, bg="#0B1220")
        header.pack(fill="x", pady=(0, 22))

        tk.Label(
            header,
            text="SECURECHECK",
            bg="#0B1220",
            fg="#60A5FA",
            font=("Segoe UI", 10, "bold")
        ).pack(anchor="w")

        ttk.Label(
            header,
            text="Password Security Analyzer",
            style="Title.TLabel"
        ).pack(anchor="w", pady=(5, 2))

        ttk.Label(
            header,
            text="Analyze password strength, detect risks and generate secure passwords.",
            style="Subtitle.TLabel"
        ).pack(anchor="w")

        self.create_password_card(main)

        content = tk.Frame(main, bg="#0B1220")
        content.pack(fill="both", expand=True, pady=15)

        content.columnconfigure(0, weight=1)
        content.columnconfigure(1, weight=1)

        self.create_results_card(content)
        self.create_generator_card(content)

        # Footer
        footer = tk.Frame(main, bg="#0B1220")
        footer.pack(fill="x", pady=(5, 0))

        tk.Label(
            footer,
            text="● SYSTEM READY",
            bg="#0B1220",
            fg="#22C55E",
            font=("Segoe UI", 9, "bold")
        ).pack(side="left")

        self.status_var = tk.StringVar(value="Ready")

        tk.Label(
            footer,
            textvariable=self.status_var,
            bg="#0B1220",
            fg="#94A3B8",
            font=("Segoe UI", 9)
        ).pack(side="right")

    # --------------------------------------------------------
    # PASSWORD INPUT CARD
    # --------------------------------------------------------

    def create_password_card(self, parent):

        card = tk.Frame(
            parent,
            bg="#111C30",
            padx=20,
            pady=18
        )
        card.pack(fill="x")

        ttk.Label(
            card,
            text="Password Analysis",
            style="CardTitle.TLabel"
        ).pack(anchor="w", pady=(0, 12))

        input_row = tk.Frame(card, bg="#111C30")
        input_row.pack(fill="x")

        self.password_entry = tk.Entry(
            input_row,
            font=("Segoe UI", 12),
            bg="#1E2B42",
            fg="#FFFFFF",
            insertbackground="white",
            relief="flat",
            show="*"
        )

        self.password_entry.pack(
            side="left",
            fill="x",
            expand=True,
            ipady=10,
            padx=(0, 10)
        )

        self.show_password = tk.BooleanVar(value=False)

        ttk.Checkbutton(
            input_row,
            text="Show",
            variable=self.show_password,
            command=self.toggle_password
        ).pack(side="right")

        button_row = tk.Frame(card, bg="#111C30")
        button_row.pack(fill="x", pady=(15, 0))

        ttk.Button(
            button_row,
            text="Analyze Password",
            command=self.analyze
        ).pack(side="left", padx=(0, 8))

        ttk.Button(
            button_row,
            text="Check Breach",
            command=self.check_breach,
            style="Secondary.TButton"
        ).pack(side="left", padx=8)

        ttk.Button(
            button_row,
            text="Clear",
            command=self.clear_all,
            style="Secondary.TButton"
        ).pack(side="right")

    # --------------------------------------------------------
    # RESULTS CARD
    # --------------------------------------------------------

    def create_results_card(self, parent):

        card = tk.Frame(
            parent,
            bg="#111C30",
            padx=18,
            pady=18
        )

        card.grid(
            row=0,
            column=0,
            sticky="nsew",
            padx=(0, 8)
        )

        ttk.Label(
            card,
            text="Security Assessment",
            style="CardTitle.TLabel"
        ).pack(anchor="w", pady=(0, 12))

        self.score_label = tk.Label(
            card,
            text="-- / 100",
            bg="#111C30",
            fg="#60A5FA",
            font=("Segoe UI", 25, "bold")
        )
        self.score_label.pack(anchor="w")

        self.strength_label = tk.Label(
            card,
            text="Waiting for analysis",
            bg="#111C30",
            fg="#94A3B8",
            font=("Segoe UI", 11, "bold")
        )
        self.strength_label.pack(anchor="w", pady=5)

        self.progress = ttk.Progressbar(
            card,
            maximum=100,
            mode="determinate",
            length=250
        )
        self.progress.pack(fill="x", pady=12)

        ttk.Label(
            card,
            text="Analysis Details",
            style="CardTitle.TLabel"
        ).pack(anchor="w", pady=(10, 8))

        self.details_label = tk.Label(
            card,
            text=(
                "Length: --\nEntropy: --\n"
                "Lowercase: --\nUppercase: --\n"
                "Numbers: --\nSpecial: --"
            ),
            bg="#111C30",
            fg="#CBD5E1",
            font=("Segoe UI", 10),
            justify="left",
            anchor="w"
        )
        self.details_label.pack(anchor="w")

        ttk.Label(
            card,
            text="Recommendations",
            style="CardTitle.TLabel"
        ).pack(anchor="w", pady=(16, 8))

        self.recommendations = tk.Text(
            card,
            height=7,
            wrap="word",
            bg="#1E2B42",
            fg="#CBD5E1",
            font=("Segoe UI", 9),
            relief="flat",
            padx=10,
            pady=8,
            state="disabled"
        )

        self.recommendations.pack(fill="both", expand=True)

        ttk.Button(
            card,
            text="Generate Security Report",
            command=self.create_report,
            style="Secondary.TButton"
        ).pack(anchor="w", pady=(12, 0))

    # --------------------------------------------------------
    # GENERATOR CARD
    # --------------------------------------------------------

    def create_generator_card(self, parent):

        card = tk.Frame(
            parent,
            bg="#111C30",
            padx=18,
            pady=18
        )

        card.grid(
            row=0,
            column=1,
            sticky="nsew",
            padx=(8, 0)
        )

        ttk.Label(
            card,
            text="Password Generator",
            style="CardTitle.TLabel"
        ).pack(anchor="w", pady=(0, 12))

        ttk.Label(
            card,
            text="Choose password length"
        ).pack(anchor="w")

        self.length_var = tk.IntVar(value=16)

        ttk.Spinbox(
            card,
            from_=12,
            to=64,
            textvariable=self.length_var,
            width=8,
            font=("Segoe UI", 11)
        ).pack(anchor="w", pady=8)

        ttk.Label(
            card,
            text="Character Categories",
            style="CardTitle.TLabel"
        ).pack(anchor="w", pady=(12, 8))

        self.lower_var = tk.BooleanVar(value=True)
        self.upper_var = tk.BooleanVar(value=True)
        self.number_var = tk.BooleanVar(value=True)
        self.special_var = tk.BooleanVar(value=True)

        options = [
            ("Lowercase letters (a-z)", self.lower_var),
            ("Uppercase letters (A-Z)", self.upper_var),
            ("Numbers (0-9)", self.number_var),
            ("Special characters (!@#)", self.special_var)
        ]

        for label, variable in options:
            ttk.Checkbutton(
                card,
                text=label,
                variable=variable
            ).pack(anchor="w", pady=5)

        ttk.Button(
            card,
            text="Generate Secure Password",
            command=self.generate
        ).pack(fill="x", pady=(18, 12))

        ttk.Label(
            card,
            text="Generated Password"
        ).pack(anchor="w", pady=(5, 5))

        self.generated_entry = tk.Entry(
            card,
            font=("Consolas", 10),
            bg="#1E2B42",
            fg="#FFFFFF",
            insertbackground="white",
            relief="flat"
        )

        self.generated_entry.pack(fill="x", ipady=9)

        ttk.Button(
            card,
            text="Copy Password",
            command=self.copy_password,
            style="Secondary.TButton"
        ).pack(anchor="w", pady=12)

        ttk.Button(
            card,
            text="View Analysis History",
            command=self.show_history,
            style="Secondary.TButton"
        ).pack(anchor="w", pady=5)

        tk.Label(
            card,
            text="Tip: Use a unique password for every account.",
            bg="#111C30",
            fg="#60A5FA",
            font=("Segoe UI", 9),
            wraplength=300,
            justify="left"
        ).pack(anchor="w", pady=(15, 0))

    # --------------------------------------------------------
    # SHOW / HIDE
    # --------------------------------------------------------

    def toggle_password(self):

        self.password_entry.config(
            show="" if self.show_password.get() else "*"
        )

    # --------------------------------------------------------
    # DISPLAY RESULTS
    # --------------------------------------------------------

    def display_results(self, results, breach_count=None):

        score = results["score"]
        strength = results["strength"]

        colors = {
            "WEAK": "#EF4444",
            "MODERATE": "#F59E0B",
            "STRONG": "#3B82F6",
            "VERY STRONG": "#22C55E"
        }

        color = colors.get(strength, "#60A5FA")

        self.score_label.config(
            text=f"{score} / 100",
            fg=color
        )

        self.strength_label.config(
            text=strength,
            fg=color
        )

        self.progress["value"] = score

        self.details_label.config(
            text=(
                f"Length: {results['length']} characters\n"
                f"Entropy: {results['entropy']} bits\n"
                f"Lowercase: {'Yes' if results['lowercase'] else 'No'}\n"
                f"Uppercase: {'Yes' if results['uppercase'] else 'No'}\n"
                f"Numbers: {'Yes' if results['numbers'] else 'No'}\n"
                f"Special: {'Yes' if results['special'] else 'No'}"
            )
        )

        self.recommendations.config(state="normal")
        self.recommendations.delete("1.0", tk.END)

        for suggestion in results["suggestions"]:
            self.recommendations.insert(
                tk.END,
                "• " + suggestion + "\n"
            )

        if breach_count is not None:
            self.recommendations.insert(
                tk.END,
                "\nBreach database: "
                + (
                    "No match found."
                    if breach_count == 0
                    else f"{breach_count:,} occurrence(s) found."
                )
            )

        self.recommendations.config(state="disabled")

    # --------------------------------------------------------
    # ANALYZE
    # --------------------------------------------------------

    def analyze(self):

        password = self.password_entry.get()

        try:
            results = analyze_password(password)

            self.last_results = results
            self.last_breach_count = None

            save_analysis(results)

            self.display_results(results)

            self.status_var.set("Analysis completed successfully.")

        except Exception as error:
            messagebox.showerror("Analysis Error", str(error))

    # --------------------------------------------------------
    # BREACH CHECK
    # --------------------------------------------------------

    def check_breach(self):

        password = self.password_entry.get()

        if not password:
            messagebox.showwarning(
                "Password Required",
                "Enter a password first."
            )
            return

        self.status_var.set("Checking breach database...")

        def worker():

            try:
                count = check_password_breach(password)

                self.root.after(
                    0,
                    lambda: self.breach_result(count, password)
                )

            except urllib.error.URLError:
                self.root.after(
                    0,
                    lambda: self.breach_error(
                        "Network error. Check your internet connection."
                    )
                )

            except Exception as error:
                self.root.after(
                    0,
                    lambda: self.breach_error(str(error))
                )

        threading.Thread(
            target=worker,
            daemon=True
        ).start()

    def breach_result(self, count, password):

        try:
            results = analyze_password(password)

            self.last_results = results
            self.last_breach_count = count

            save_analysis(results, count)
            self.display_results(results, count)

            self.status_var.set("Breach check completed.")

        except Exception as error:
            messagebox.showerror("Error", str(error))

    def breach_error(self, error):

        self.status_var.set("Breach check failed.")

        messagebox.showerror(
            "Breach Check Error",
            error
        )

    # --------------------------------------------------------
    # GENERATE
    # --------------------------------------------------------

    def generate(self):

        try:
            password = generate_password(
                length=self.length_var.get(),
                use_lowercase=self.lower_var.get(),
                use_uppercase=self.upper_var.get(),
                use_numbers=self.number_var.get(),
                use_special=self.special_var.get()
            )

            self.generated_entry.delete(0, tk.END)
            self.generated_entry.insert(0, password)

            self.status_var.set("Secure password generated.")

        except (ValueError, tk.TclError) as error:
            messagebox.showerror("Generator Error", str(error))

    # --------------------------------------------------------
    # COPY
    # --------------------------------------------------------

    def copy_password(self):

        password = self.generated_entry.get()

        if not password:
            messagebox.showwarning(
                "Nothing to Copy",
                "Generate a password first."
            )
            return

        self.root.clipboard_clear()
        self.root.clipboard_append(password)
        self.root.update()

        self.status_var.set("Generated password copied.")

    # --------------------------------------------------------
    # REPORT
    # --------------------------------------------------------

    def create_report(self):

        if self.last_results is None:
            messagebox.showwarning(
                "No Analysis",
                "Analyze a password first."
            )
            return

        try:
            report_path = generate_report(
                self.last_results,
                self.last_breach_count
            )

            messagebox.showinfo(
                "Report Created",
                f"Report saved successfully:\n{report_path}"
            )

        except OSError as error:
            messagebox.showerror("Report Error", str(error))

    # --------------------------------------------------------
    # CLEAR
    # --------------------------------------------------------

    def clear_all(self):

        self.password_entry.delete(0, tk.END)
        self.generated_entry.delete(0, tk.END)

        self.score_label.config(
            text="-- / 100",
            fg="#60A5FA"
        )

        self.strength_label.config(
            text="Waiting for analysis",
            fg="#94A3B8"
        )

        self.progress["value"] = 0

        self.details_label.config(
            text=(
                "Length: --\nEntropy: --\n"
                "Lowercase: --\nUppercase: --\n"
                "Numbers: --\nSpecial: --"
            )
        )

        self.recommendations.config(state="normal")
        self.recommendations.delete("1.0", tk.END)
        self.recommendations.config(state="disabled")

        self.last_results = None
        self.last_breach_count = None

        self.status_var.set("Fields cleared.")

    # --------------------------------------------------------
    # HISTORY
    # --------------------------------------------------------

    def show_history(self):

        records = get_history()

        history_window = tk.Toplevel(self.root)
        history_window.title("Analysis History")
        history_window.geometry("780x400")
        history_window.configure(bg="#0B1220")

        tk.Label(
            history_window,
            text="PASSWORD ANALYSIS HISTORY",
            bg="#0B1220",
            fg="#FFFFFF",
            font=("Segoe UI", 16, "bold")
        ).pack(anchor="w", padx=20, pady=15)

        table_frame = tk.Frame(
            history_window,
            bg="#111C30"
        )

        table_frame.pack(
            fill="both",
            expand=True,
            padx=20,
            pady=(0, 20)
        )

        columns = (
            "Date",
            "Length",
            "Score",
            "Strength",
            "Breach Count"
        )

        table = ttk.Treeview(
            table_frame,
            columns=columns,
            show="headings"
        )

        for column in columns:
            table.heading(column, text=column)
            table.column(
                column,
                width=135,
                anchor="center"
            )

        scrollbar = ttk.Scrollbar(
            table_frame,
            orient="vertical",
            command=table.yview
        )

        table.configure(yscrollcommand=scrollbar.set)

        table.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")

        for record in records:
            table.insert("", tk.END, values=record)

        if not records:
            tk.Label(
                history_window,
                text="No analysis history available.",
                bg="#0B1220",
                fg="#94A3B8",
                font=("Segoe UI", 11)
            ).pack(pady=10)


# ============================================================
# APPLICATION ENTRY POINT
# ============================================================

if __name__ == "__main__":

    if "--test" in sys.argv:
        unittest.main(argv=[sys.argv[0]])

    else:
        root = tk.Tk()
        app = PasswordAnalyzerApp(root)
        root.mainloop()
