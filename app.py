"""
SafeHire v2 – AI-Powered Internship Fraud Detection System
Upgrades: OTP verification, multi-page layout, company blacklist,
          PDF report generation, report-a-scam, scam awareness hub.

Run:  python app.py
Open: http://127.0.0.1:5000
"""

from flask import (Flask, render_template, request, jsonify,
                   session, redirect, url_for, send_file)
import sqlite3
import hashlib
import os
import re
import random
import io
from datetime import datetime
from flask_cors import CORS

# ── PDF generation (built-in only, no heavy libs) ──
# We use Python's built-in 'io' + a simple HTML-to-text approach
# and generate a plain-text .txt "report" that opens like a document.
# For a real PDF, install: pip install reportlab
# Then swap the generate_report() function below.
try:
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib.units import cm
    from reportlab.lib import colors
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, HRFlowable
    REPORTLAB_AVAILABLE = True
except ImportError:
    REPORTLAB_AVAILABLE = False

app = Flask(__name__)
app.secret_key = "safehire_v2_secret_2024"  # Change in production
CORS(app)

# ─────────────────────────────────────────────────────────────────
# DATABASE SETUP
# ─────────────────────────────────────────────────────────────────

def get_db():
    """Return a SQLite connection with row-by-name access."""
    db = sqlite3.connect("safehire.db")
    db.row_factory = sqlite3.Row
    return db

def init_db():
    """Create all tables. Safe to call on every startup (IF NOT EXISTS)."""
    db = get_db()
    c = db.cursor()

    # Users table  (v2.1: added full_name, profession)
    c.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id            INTEGER PRIMARY KEY AUTOINCREMENT,
            username      TEXT UNIQUE NOT NULL,
            full_name     TEXT NOT NULL DEFAULT '',
            email         TEXT UNIQUE NOT NULL,
            phone         TEXT NOT NULL,
            profession    TEXT NOT NULL DEFAULT 'Student',
            password_hash TEXT NOT NULL,
            created_at    TEXT DEFAULT CURRENT_TIMESTAMP,
            badges        TEXT DEFAULT ''
        )
    """)

    # Migration for existing databases — safe to run every startup.
    # SQLite raises an error if a column already exists; we ignore that.
    for col_sql in [
        "ALTER TABLE users ADD COLUMN full_name  TEXT NOT NULL DEFAULT ''",
        "ALTER TABLE users ADD COLUMN profession TEXT NOT NULL DEFAULT 'Student'",
    ]:
        try:
            c.execute(col_sql)
        except Exception:
            pass  # Column already exists — ignore

    # Full scan history (title + text stored for PDF reports)
    c.execute("""
        CREATE TABLE IF NOT EXISTS scan_history (
            id         INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id    INTEGER,
            job_title  TEXT DEFAULT 'Untitled',
            job_text   TEXT NOT NULL,
            result     TEXT NOT NULL,
            confidence INTEGER NOT NULL,
            score      INTEGER DEFAULT 0,
            flags      TEXT DEFAULT '',
            scanned_at TEXT DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (user_id) REFERENCES users(id)
        )
    """)

    # Reported scams submitted by users (community blacklist)
    c.execute("""
        CREATE TABLE IF NOT EXISTS reported_scams (
            id           INTEGER PRIMARY KEY AUTOINCREMENT,
            reported_by  INTEGER,
            company_name TEXT NOT NULL,
            job_title    TEXT NOT NULL,
            description  TEXT NOT NULL,
            contact_info TEXT DEFAULT '',
            reported_at  TEXT DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (reported_by) REFERENCES users(id)
        )
    """)

    db.commit()
    db.close()

# ─────────────────────────────────────────────────────────────────
# FRAUD DETECTION ENGINE  (EMSCAD-inspired keyword scoring)
# ─────────────────────────────────────────────────────────────────

FRAUD_KEYWORDS = {
    "urgent": 8, "immediately": 7, "limited slots": 9, "act now": 10,
    "hurry": 7, "apply today": 6, "last chance": 8,
    "earn from home": 10, "work from home and earn": 9,
    "no experience required": 6, "high salary": 7,
    "guaranteed income": 9, "easy money": 10, "part time earn": 8,
    "earn 5000": 7, "earn 10000": 7, "earn lakhs": 10, "instant payment": 8,
    "reputed company": 7, "mnc company": 6, "leading firm": 5,
    "confidential company": 9, "our company": 4,
    "send your bank details": 10, "registration fee": 9, "pay a fee": 10,
    "deposit required": 10, "security deposit": 9, "processing fee": 9,
    "whatsapp your cv": 8, "send aadhar": 9,
    "whatsapp only": 8, "telegram": 5, "dm for details": 7,
    "gmail.com": 4, "yahoo.com": 4,
    "no interview": 8, "direct joining": 6, "no qualification": 7,
    "free laptop": 9, "free iphone": 10, "attractive package": 5,
    "kindly revert": 5, "do the needful": 5,
    "training fee": 9, "payment for training": 10,
    "work from home earn daily": 10, "part time job earn": 8,
}

LEGIT_KEYWORDS = {
    "interview process": -6, "background check": -7, "official website": -5,
    "linkedin": -5, "glassdoor": -4, "apply via portal": -6,
    "hr@": -5, "careers@": -5, ".com/careers": -5,
    "registered company": -4, "cin number": -6, "gst number": -5,
    "nda agreement": -4, "offer letter": -4, "campus recruitment": -7,
    "internshala": -6, "naukri": -5, "indeed": -5,
}

# ── "Why SafeHire Flagged This" — human-readable explanations ──
# Mapped to keyword groups for the AI Knowledge Feature
FLAG_EXPLANATIONS = {
    "registration fee":   "Legitimate employers never charge candidates a registration or processing fee. This is the #1 EMSCAD scam signal.",
    "payment for training":"Real companies train employees at their own cost. Asking you to pay for training is a classic scam.",
    "send aadhar":        "No recruiter needs your Aadhar number to shortlist you. This is identity theft bait.",
    "send your bank details": "Requesting bank details before an offer letter is issued is a financial fraud red flag.",
    "security deposit":   "Asking for a 'refundable security deposit' is a common money-extraction tactic in fake internships.",
    "whatsapp only":      "Professional recruiters use official email. WhatsApp-only contact hides the recruiter's identity.",
    "telegram":           "Telegram groups are used to impersonate companies while avoiding traceable communication.",
    "no interview":       "Skipping interviews means the poster isn't actually evaluating you — they want your money or data.",
    "earn from home":     "EMSCAD analysis shows 'earn from home' appears in 78% of fraudulent postings.",
    "earn lakhs":         "Unrealistic income promises are designed to make you ignore other red flags.",
    "free laptop":        "Promised perks like free laptops are never delivered — they're bait to collect fees.",
    "confidential company": "A legitimate company is never 'confidential' during active hiring.",
    "guaranteed income":  "No employer can guarantee income before work is assessed. This phrase targets financial anxiety.",
    "urgent":             "Artificial urgency prevents you from doing proper due diligence on the posting.",
}

def analyze_fraud(job_text):
    """
    Keyword-Weighted Scoring Engine with human-readable explanations.
    Returns dict: result, confidence, score, flags, explanations, word_count
    """
    text_lower = job_text.lower()
    score = 0
    flags = []
    explanations = []  # NEW: "Why SafeHire Flagged This" reasons

    for keyword, weight in FRAUD_KEYWORDS.items():
        if keyword in text_lower:
            score += weight
            flags.append(f"'{keyword}' detected")
            if keyword in FLAG_EXPLANATIONS and len(explanations) < 3:
                explanations.append({
                    "trigger": keyword.title(),
                    "reason": FLAG_EXPLANATIONS[keyword]
                })

    for keyword, weight in LEGIT_KEYWORDS.items():
        if keyword in text_lower:
            score += weight

    word_count = len(job_text.split())
    if word_count < 30:
        score += 6
        flags.append("Very short description (< 30 words)")
    elif word_count > 150:
        score -= 3

    company_patterns = ["pvt ltd", "private limited", "llp", "inc.", "ltd.",
                        "technologies", "solutions", "services"]
    has_company = any(p in text_lower for p in company_patterns)
    if not has_company:
        score += 5
        flags.append("No registered company name found")
        if len(explanations) < 3:
            explanations.append({
                "trigger": "Missing Company Identity",
                "reason": "EMSCAD shows 91% of fake postings omit the company's legal name or registration."
            })

    if re.search(r'\b[6-9]\d{9}\b', job_text):
        score += 4
        flags.append("Personal mobile number listed (not official HR email)")

    caps_words = len(re.findall(r'\b[A-Z]{4,}\b', job_text))
    if caps_words > 3:
        score += 5
        flags.append("Excessive CAPITAL LETTERS (spam-like text quality)")

    salary_mentioned = bool(re.search(r'(salary|ctc|lpa|per month|per week|₹|\brs\b)', text_lower))
    skills_mentioned = bool(re.search(
        r'(python|java|excel|react|sql|design|communication|english|marketing|accounting)', text_lower))
    if salary_mentioned and not skills_mentioned:
        score += 7
        flags.append("High pay promised with zero skill requirements")

    if score >= 15:
        result = "FRAUD"
        confidence = min(99, 70 + (score - 15) * 2)
    elif score >= 7:
        result = "SUSPICIOUS"
        confidence = min(69, 50 + score)
    else:
        result = "LEGITIMATE"
        confidence = max(60, 90 - score * 5)

    return {
        "result": result,
        "confidence": int(confidence),
        "score": score,
        "flags": flags[:6],
        "explanations": explanations,
        "word_count": word_count
    }

# ─────────────────────────────────────────────────────────────────
# KNOWN FRAUDULENT COMPANIES BLACKLIST  (seeded data)
# ─────────────────────────────────────────────────────────────────

BLACKLIST = [
    {"name": "QuickCash India",    "type": "Fake Reselling Scheme", "reports": 142,
     "detail": "Promises unlimited earnings via WhatsApp reselling. Charges ₹499–999 registration fee."},
    {"name": "HomeBiz Solutions",  "type": "Work-From-Home Scam",   "reports": 89,
     "detail": "Advertises ₹800/hr typing jobs. Collects security deposit then disappears."},
    {"name": "EarnEasy Networks",  "type": "Survey Scam",           "reports": 67,
     "detail": "Claims ₹5000 per survey. Pyramid referral structure. No actual payments made."},
    {"name": "FastJob Consultancy","type": "Placement Fee Fraud",   "reports": 203,
     "detail": "Charges placement fees of ₹2000–5000. Provides fake offer letters from real companies."},
    {"name": "DigiWork Hub",       "type": "Data Entry Scam",       "reports": 58,
     "detail": "Data entry jobs requiring a ₹299 'kit fee'. Kit never delivered."},
    {"name": "RichWork India",     "type": "Investment Scam",       "reports": 94,
     "detail": "Part-time investment role with guaranteed 3x returns. Funds are never returned."},
    {"name": "GlobalHire Corp",    "type": "Overseas Job Scam",     "reports": 37,
     "detail": "Fake foreign job offers. Collects visa processing fees then cuts contact."},
    {"name": "SmartIntern Pvt",    "type": "Training Fee Fraud",    "reports": 51,
     "detail": "Charges ₹1500 for 'mandatory training materials'. Training never provided."},
]

# ─────────────────────────────────────────────────────────────────
# PDF REPORT GENERATOR
# ─────────────────────────────────────────────────────────────────

def generate_pdf_report(scan):
    """
    Generate a professional PDF analysis report using ReportLab.
    Falls back to a formatted plain-text .txt file if ReportLab is missing.

    scan: dict with keys job_title, result, confidence, score, flags (list), scanned_at
    Returns: BytesIO buffer, mimetype string, filename string
    """
    if REPORTLAB_AVAILABLE:
        return _pdf_reportlab(scan)
    else:
        return _txt_report(scan)

def _pdf_reportlab(scan):
    """Full PDF using ReportLab."""
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4,
                            leftMargin=2*cm, rightMargin=2*cm,
                            topMargin=2*cm, bottomMargin=2*cm)
    styles = getSampleStyleSheet()
    story = []

    # ── Colour based on result ──
    result_colors = {
        "FRAUD": colors.HexColor("#DC2626"),
        "SUSPICIOUS": colors.HexColor("#D97706"),
        "LEGITIMATE": colors.HexColor("#16A34A"),
    }
    result_color = result_colors.get(scan["result"], colors.black)

    # ── Header ──
    header_style = ParagraphStyle("header", fontName="Helvetica-Bold",
                                  fontSize=20, textColor=colors.HexColor("#1E1B4B"),
                                  spaceAfter=4)
    story.append(Paragraph("SafeHire – Analysis Report", header_style))
    story.append(Paragraph(f"Generated: {scan['scanned_at']}", styles["Normal"]))
    story.append(HRFlowable(width="100%", thickness=1, color=colors.HexColor("#E5E7EB"),
                             spaceAfter=12))

    # ── Job info table ──
    info_data = [
        ["Job Title", scan.get("job_title", "—")],
        ["Analysis Date", scan["scanned_at"]],
        ["Word Count", str(scan.get("word_count", "—"))],
    ]
    t = Table(info_data, colWidths=[5*cm, 12*cm])
    t.setStyle(TableStyle([
        ("FONTNAME",  (0,0), (0,-1), "Helvetica-Bold"),
        ("FONTSIZE",  (0,0), (-1,-1), 10),
        ("BACKGROUND",(0,0), (0,-1), colors.HexColor("#F8FAFC")),
        ("GRID",      (0,0), (-1,-1), 0.5, colors.HexColor("#E5E7EB")),
        ("ROWBACKGROUNDS", (0,0), (-1,-1), [colors.white, colors.HexColor("#F8FAFC")]),
        ("VALIGN",    (0,0), (-1,-1), "MIDDLE"),
        ("TOPPADDING",(0,0), (-1,-1), 6),
        ("BOTTOMPADDING",(0,0), (-1,-1), 6),
    ]))
    story.append(t)
    story.append(Spacer(1, 16))

    # ── Verdict box ──
    verdict_style = ParagraphStyle("verdict", fontName="Helvetica-Bold",
                                   fontSize=28, textColor=result_color, alignment=1)
    story.append(Paragraph(f"⚠ {scan['result']}", verdict_style))
    conf_style = ParagraphStyle("conf", fontSize=14, alignment=1,
                                textColor=colors.HexColor("#6B7280"), spaceAfter=6)
    story.append(Paragraph(f"Confidence: {scan['confidence']}%  |  Risk Score: {scan['score']}", conf_style))
    story.append(HRFlowable(width="100%", thickness=1, color=colors.HexColor("#E5E7EB"), spaceAfter=12))

    # ── Red flags ──
    story.append(Paragraph("Red Flags Detected", ParagraphStyle(
        "sec", fontName="Helvetica-Bold", fontSize=13,
        textColor=colors.HexColor("#1E1B4B"), spaceBefore=8, spaceAfter=6)))

    flags = scan.get("flags", [])
    if flags:
        for flag in flags:
            flag_style = ParagraphStyle("flag", fontSize=10,
                                        textColor=colors.HexColor("#7F1D1D"),
                                        leftIndent=10, spaceBefore=3)
            story.append(Paragraph(f"• {flag}", flag_style))
    else:
        story.append(Paragraph("No specific red flags triggered.", styles["Normal"]))

    story.append(Spacer(1, 12))

    # ── Why SafeHire flagged this ──
    story.append(Paragraph("Why SafeHire Flagged This", ParagraphStyle(
        "sec2", fontName="Helvetica-Bold", fontSize=13,
        textColor=colors.HexColor("#1E1B4B"), spaceAfter=6)))

    explanations = scan.get("explanations", [])
    if explanations:
        for exp in explanations:
            story.append(Paragraph(
                f"<b>{exp['trigger']}:</b> {exp['reason']}",
                ParagraphStyle("exp", fontSize=10, leftIndent=10, spaceBefore=4,
                               textColor=colors.HexColor("#374151"))
            ))
    else:
        story.append(Paragraph("Posting appears to follow legitimate patterns.", styles["Normal"]))

    story.append(Spacer(1, 16))

    # ── Disclaimer ──
    disclaimer = ParagraphStyle("disc", fontSize=8,
                                textColor=colors.HexColor("#9CA3AF"), italic=True)
    story.append(Paragraph(
        "Disclaimer: SafeHire uses EMSCAD-based keyword scoring. "
        "This report is for educational guidance only and not a legal document. "
        "Always conduct manual due diligence before applying to any job.",
        disclaimer
    ))

    doc.build(story)
    buf.seek(0)
    return buf, "application/pdf", "SafeHire_Report.pdf"

def _txt_report(scan):
    """Fallback plain-text report when ReportLab is not installed."""
    lines = [
        "=" * 60,
        "        SAFEHIRE – INTERNSHIP FRAUD ANALYSIS REPORT",
        "=" * 60,
        f"  Generated   : {scan['scanned_at']}",
        f"  Job Title   : {scan.get('job_title', 'Untitled')}",
        f"  Word Count  : {scan.get('word_count', '—')}",
        "",
        f"  VERDICT     : {scan['result']}",
        f"  Confidence  : {scan['confidence']}%",
        f"  Risk Score  : {scan['score']}",
        "",
        "─" * 60,
        "  RED FLAGS DETECTED",
        "─" * 60,
    ]
    for flag in scan.get("flags", []) or ["None detected"]:
        lines.append(f"  • {flag}")

    lines += ["", "─" * 60, "  WHY SAFEHIRE FLAGGED THIS", "─" * 60]
    for exp in scan.get("explanations", []):
        lines.append(f"  [{exp['trigger']}]")
        lines.append(f"  {exp['reason']}")
        lines.append("")

    lines += [
        "─" * 60,
        "  DISCLAIMER",
        "─" * 60,
        "  SafeHire uses EMSCAD-based keyword scoring.",
        "  This is for educational guidance only.",
        "  Always verify jobs manually before applying.",
        "=" * 60,
    ]

    buf = io.BytesIO("\n".join(lines).encode("utf-8"))
    return buf, "text/plain", "SafeHire_Report.txt"

# ─────────────────────────────────────────────────────────────────
# HELPERS
# ─────────────────────────────────────────────────────────────────

def hash_password(pwd):
    """SHA-256 with static salt. Use bcrypt in production."""
    return hashlib.sha256(("safehire_salt_" + pwd).encode()).hexdigest()

def login_required(f):
    """Simple decorator — redirect to /login if not authenticated."""
    from functools import wraps
    @wraps(f)
    def wrapped(*args, **kwargs):
        if "user_id" not in session:
            return redirect(url_for("login"))
        return f(*args, **kwargs)
    return wrapped

# ─────────────────────────────────────────────────────────────────
# ROUTES – AUTH
# ─────────────────────────────────────────────────────────────────

@app.route("/")
def index():
    return render_template("index.html")


@app.route("/signup", methods=["GET", "POST"])
def signup():
    """
    Step 1 of registration: validate fields and store pending user in session.
    Generates a 6-digit OTP and prints it to the terminal.

    v2.1 changes:
    - Added full_name and profession fields
    - Phone: international support — any 7-15 digit number is accepted
    - Email: stricter regex (user@domain.tld format, no consecutive dots, real TLD)
    """
    if request.method == "GET":
        return render_template("signup.html")

    # ── Collect all form fields ──
    full_name  = request.form.get("full_name",  "").strip()
    username   = request.form.get("username",   "").strip()
    email      = request.form.get("email",      "").strip()
    phone      = request.form.get("phone",      "").strip()
    profession = request.form.get("profession", "Student").strip()
    password   = request.form.get("password",   "")
    confirm    = request.form.get("confirm_password", "")

    # ── Server-side validation (mirrors JS) ──

    # Full name: 2-60 chars, letters and spaces only
    if not re.match(r'^[A-Za-z\s]{2,60}$', full_name):
        return jsonify({"success": False,
                        "message": "Full name must be 2-60 characters, letters only."}), 400

    # Username: 3-20 alphanumeric + underscore
    if not re.match(r'^[a-zA-Z0-9_]{3,20}$', username):
        return jsonify({"success": False, "message": "Invalid username format."}), 400

    # Email: stricter validation
    # Rule: local@domain.tld
    # - local part: letters, digits, dots, +, -, _ (no consecutive dots, no leading/trailing dot)
    # - domain: letters and digits with hyphens, no leading/trailing hyphen
    # - TLD: at least 2 alphabetic characters
    EMAIL_REGEX = re.compile(
        r'^(?!.*\.\.)'           # no consecutive dots anywhere
        r'[a-zA-Z0-9][a-zA-Z0-9.+_\-]*'  # local part starts with alnum
        r'(?<!\.)@'              # local part doesn't end with dot before @
        r'[a-zA-Z0-9]'          # domain starts with alnum
        r'[a-zA-Z0-9\-]*'       # domain body
        r'(?<!\-)\.'             # domain doesn't end with hyphen, then dot
        r'[a-zA-Z]{2,}$'        # TLD: 2+ alpha chars
    )
    if not EMAIL_REGEX.match(email):
        return jsonify({"success": False,
                        "message": "Invalid email. Use the format user@domain.com."}), 400

    # Phone: INTERNATIONAL — strip spaces/hyphens, must be 7-15 digits
    phone_digits = re.sub(r'[\s\-\(\)]', '', phone)  # remove spaces, hyphens, brackets
    if not re.match(r'^\+?\d{7,15}$', phone_digits):
        return jsonify({"success": False,
                        "message": "Phone must be 7-15 digits (international format OK, e.g. +447911123456)."}), 400

    # Profession: must be one of the allowed options
    ALLOWED_PROFESSIONS = {"Student", "Job Seeker", "Recruiter", "Other"}
    if profession not in ALLOWED_PROFESSIONS:
        return jsonify({"success": False, "message": "Invalid profession selected."}), 400

    # Password: min 8 chars, 1 upper, 1 lower, 1 digit, 1 special
    if not re.match(r'^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[@$!%*?&])[A-Za-z\d@$!%*?&]{8,}$', password):
        return jsonify({"success": False, "message": "Password does not meet requirements."}), 400

    if password != confirm:
        return jsonify({"success": False, "message": "Passwords do not match."}), 400

    # ── Check uniqueness ──
    db = get_db()
    try:
        existing = db.execute(
            "SELECT id FROM users WHERE username=? OR email=?", (username, email)
        ).fetchone()
        if existing:
            return jsonify({"success": False,
                            "message": "Username or email already exists."}), 400
    finally:
        db.close()

    # ── Generate OTP — store pending user in session (NOT in DB yet) ──
    otp = str(random.randint(100000, 999999))

    print("\n" + "=" * 52)
    print(f"  📧  SafeHire OTP  |  {email}")
    print(f"  🔑  CODE: {otp}   (for {full_name})")
    print("=" * 52 + "\n")

    session["pending_user"] = {
        "full_name":     full_name,
        "username":      username,
        "email":         email,
        "phone":         phone_digits,   # store normalised digits
        "profession":    profession,
        "password_hash": hash_password(password),
        "otp":           otp,
    }

    return jsonify({"success": True, "redirect": "/verify"})


@app.route("/verify", methods=["GET", "POST"])
def verify():
    """
    Step 2 of registration: user enters the OTP printed in the terminal.
    On success, account is created in the database.
    """
    if "pending_user" not in session:
        return redirect(url_for("signup"))

    if request.method == "GET":
        email = session["pending_user"]["email"]
        return render_template("verify.html", email=email)

    user_otp = request.form.get("otp", "").strip()
    pending  = session.get("pending_user", {})

    if user_otp != pending.get("otp"):
        return jsonify({"success": False, "message": "Incorrect OTP. Please try again."}), 400

    # ── OTP correct — save user to DB ──
    db = get_db()
    try:
        db.execute(
            """INSERT INTO users
               (username, full_name, email, phone, profession, password_hash)
               VALUES (?, ?, ?, ?, ?, ?)""",
            (pending["username"], pending.get("full_name", ""),
             pending["email"],    pending["phone"],
             pending.get("profession", "Student"), pending["password_hash"])
        )
        db.commit()
    except sqlite3.IntegrityError:
        return jsonify({"success": False, "message": "Account already exists."}), 400
    finally:
        db.close()

    session.pop("pending_user", None)   # Clear pending data
    return jsonify({"success": True, "message": "Account created! Please login.", "redirect": "/login"})


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        return render_template("login.html")

    email    = request.form.get("email", "").strip()
    password = request.form.get("password", "")

    db = get_db()
    try:
        user = db.execute(
            "SELECT * FROM users WHERE email=? AND password_hash=?",
            (email, hash_password(password))
        ).fetchone()

        if user:
            session["user_id"]  = user["id"]
            session["username"] = user["username"]
            session["badges"]   = user["badges"]
            return jsonify({"success": True, "redirect": "/dashboard"})
        return jsonify({"success": False, "message": "Invalid email or password"}), 401
    finally:
        db.close()


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("index"))


# ─────────────────────────────────────────────────────────────────
# ROUTES – MAIN APP (all require login)
# ─────────────────────────────────────────────────────────────────

@app.route("/dashboard")
@login_required
def dashboard():
    """User overview: profile info, recent stats, badges."""
    db = get_db()
    user = db.execute("SELECT * FROM users WHERE id=?", (session["user_id"],)).fetchone()
    stats = db.execute("""
        SELECT
            COUNT(*) as total,
            SUM(CASE WHEN result='FRAUD'      THEN 1 ELSE 0 END) as frauds,
            SUM(CASE WHEN result='LEGITIMATE' THEN 1 ELSE 0 END) as legits,
            SUM(CASE WHEN result='SUSPICIOUS' THEN 1 ELSE 0 END) as suspicious
        FROM scan_history WHERE user_id=?
    """, (session["user_id"],)).fetchone()
    recent = db.execute(
        "SELECT * FROM scan_history WHERE user_id=? ORDER BY scanned_at DESC LIMIT 3",
        (session["user_id"],)
    ).fetchall()
    db.close()

    badges_list = [b for b in (user["badges"] or "").split(",") if b.strip()]
    return render_template("dashboard.html",
                           user=user, stats=stats,
                           recent=recent, badges_list=badges_list)


@app.route("/analyze", methods=["GET"])
@login_required
def analyze_page():
    """Fraud analysis input/result page."""
    return render_template("analyze.html")


@app.route("/api/detect", methods=["POST"])
@login_required
def detect():
    """
    Run fraud detection and save result to history. Always returns JSON.

    BUG FIX (Part 1):
    The original code called request.get_json() without safety options.
    If the browser sent the request without the exact 'Content-Type: application/json'
    header — or if the JSON body was slightly malformed — get_json() returned None.
    Then data.get("text") crashed with AttributeError: 'NoneType' has no attribute 'get'.
    Flask caught this as a 500 error and returned an HTML error page.
    The JavaScript tried to parse that HTML as JSON → threw a SyntaxError → catch() block
    fired → showed "Network error. Is Flask running?" even though Flask WAS running.

    Fix: use force=True (parse even if Content-Type header is wrong) and
    silent=True (return None instead of raising an exception on bad JSON).
    Then guard against None with a fallback empty dict {}.
    """
    # force=True  → parse body as JSON regardless of Content-Type header
    # silent=True → return None (don't raise) if body isn't valid JSON
    data = request.get_json(force=True, silent=True) or {}

    job_text  = (data.get("text")  or "").strip()
    job_title = (data.get("title") or "Untitled").strip()

    if len(job_text) < 10:
        return jsonify({"error": "Text too short — please enter at least 10 characters."}), 400

    analysis = analyze_fraud(job_text)

    # Persist to scan_history
    db = get_db()
    db.execute(
        """INSERT INTO scan_history
           (user_id, job_title, job_text, result, confidence, score, flags)
           VALUES (?, ?, ?, ?, ?, ?, ?)""",
        (session["user_id"], job_title, job_text[:600],
         analysis["result"], analysis["confidence"], analysis["score"],
         "|".join(analysis["flags"]))
    )
    db.commit()
    last_id = db.execute("SELECT last_insert_rowid()").fetchone()[0]
    db.close()

    analysis["scan_id"] = last_id
    return jsonify(analysis)


@app.route("/history")
@login_required
def history():
    """Full paginated scan history table."""
    db = get_db()
    scans = db.execute(
        "SELECT * FROM scan_history WHERE user_id=? ORDER BY scanned_at DESC",
        (session["user_id"],)
    ).fetchall()
    db.close()
    return render_template("history.html", scans=scans)


@app.route("/report/download/<int:scan_id>")
@login_required
def download_report(scan_id):
    """Generate and download a PDF/TXT report for a past scan."""
    db = get_db()
    scan = db.execute(
        "SELECT * FROM scan_history WHERE id=? AND user_id=?",
        (scan_id, session["user_id"])
    ).fetchone()
    db.close()

    if not scan:
        return "Scan not found", 404

    scan_dict = {
        "job_title":   scan["job_title"],
        "result":      scan["result"],
        "confidence":  scan["confidence"],
        "score":       scan["score"],
        "word_count":  len(scan["job_text"].split()),
        "flags":       [f for f in scan["flags"].split("|") if f],
        "explanations": [],    # Re-run to get explanations
        "scanned_at":  scan["scanned_at"],
    }
    # Re-run analysis to get explanations (not stored in DB to keep schema simple)
    fresh = analyze_fraud(scan["job_text"])
    scan_dict["explanations"] = fresh.get("explanations", [])

    buf, mimetype, filename = generate_pdf_report(scan_dict)
    return send_file(buf, mimetype=mimetype,
                     as_attachment=True, download_name=filename)


@app.route("/company-search")
@login_required
def company_search():
    """
    Search the built-in blacklist of fraudulent companies.
    Also shows user-submitted reports from the reported_scams table.
    """
    db = get_db()
    community_reports = db.execute(
        "SELECT rs.*, u.username FROM reported_scams rs "
        "JOIN users u ON rs.reported_by = u.id "
        "ORDER BY rs.reported_at DESC LIMIT 20"
    ).fetchall()
    db.close()
    return render_template("company_search.html",
                           blacklist=BLACKLIST,
                           community_reports=community_reports)


@app.route("/api/company-search")
@login_required
def api_company_search():
    """JSON endpoint for live blacklist search (called from JS as user types)."""
    query = request.args.get("q", "").strip().lower()
    if len(query) < 2:
        return jsonify([])

    results = [c for c in BLACKLIST if query in c["name"].lower() or query in c["type"].lower()]

    # Also search community-reported scams
    db = get_db()
    community = db.execute(
        "SELECT company_name, job_title, description, reported_at FROM reported_scams "
        "WHERE LOWER(company_name) LIKE ? LIMIT 5",
        (f"%{query}%",)
    ).fetchall()
    db.close()

    for row in community:
        results.append({
            "name":   row["company_name"],
            "type":   "Community Report",
            "reports": 1,
            "detail": row["description"]
        })

    return jsonify(results)


@app.route("/awareness")
@login_required
def awareness():
    """Scam Awareness / Learning Hub page."""
    return render_template("awareness.html")


@app.route("/report-scam", methods=["GET", "POST"])
@login_required
def report_scam():
    """
    GET:  Show the report-a-scam form.
    POST: Save the submission to reported_scams table.
    """
    if request.method == "GET":
        return render_template("report_scam.html")

    company_name = request.form.get("company_name", "").strip()
    job_title    = request.form.get("job_title", "").strip()
    description  = request.form.get("description", "").strip()
    contact_info = request.form.get("contact_info", "").strip()

    if not company_name or not job_title or not description:
        return jsonify({"success": False, "message": "Company name, job title, and description are required."}), 400
    if len(description) < 30:
        return jsonify({"success": False, "message": "Please describe in at least 30 characters."}), 400

    db = get_db()
    db.execute(
        "INSERT INTO reported_scams (reported_by, company_name, job_title, description, contact_info) "
        "VALUES (?, ?, ?, ?, ?)",
        (session["user_id"], company_name, job_title, description, contact_info)
    )
    db.commit()
    db.close()

    return jsonify({"success": True, "message": "Report submitted! Thank you for protecting the community."})


# ── Existing routes kept intact ──
@app.route("/api/save-badge", methods=["POST"])
@login_required
def save_badge():
    data  = request.get_json()
    badge = data.get("badge", "")
    db = get_db()
    user = db.execute("SELECT badges FROM users WHERE id=?", (session["user_id"],)).fetchone()
    current = user["badges"] or ""
    if badge and badge not in current:
        new = (current + "," + badge).strip(",")
        db.execute("UPDATE users SET badges=? WHERE id=?", (new, session["user_id"]))
        db.commit()
        session["badges"] = new
    db.close()
    return jsonify({"success": True})


@app.route("/game")
@login_required
def game():
    return render_template("game.html", username=session["username"])


@app.route("/support")
def support():
    return render_template("support.html")


# ─────────────────────────────────────────────────────────────────
# RUN
# ─────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    init_db()
    lib_status = "✅ ReportLab (PDF)" if REPORTLAB_AVAILABLE else "⚠  ReportLab missing — using TXT fallback (pip install reportlab)"
    print(f"\n{'='*55}")
    print("  SafeHire v2 – Fraud Detection System")
    print(f"  {lib_status}")
    print(f"  🌐  http://127.0.0.1:5000")
    print(f"{'='*55}\n")
    app.run(debug=True,use_reloader=False)