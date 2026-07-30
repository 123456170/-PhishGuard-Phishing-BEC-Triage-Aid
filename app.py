"""
PhishGuard - Offline Phishing/BEC Detection Triage Aid
======================================================
DISCLAIMER: This tool is a detection/triage aid for educational and testing purposes only.
It is NOT an autonomous blocking system. Real deployment requires integration with an
enterprise email security gateway (SEG), MTA, or SIEM. Never rely solely on this tool
for production email security decisions.

All analysis is performed locally. No data leaves this machine. No API keys required.
Semantic analysis uses offline heuristic/NLP pattern matching as a stand-in for LLM
analysis to satisfy the zero-API-key constraint.
"""

import streamlit as st
import pandas as pd
import re
import json
import hashlib
from datetime import datetime, timezone
from pathlib import Path
from email import policy
from email.parser import BytesParser
from typing import Dict, List, Optional, Tuple

import Levenshtein
from faker import Faker

# ─── Configuration ────────────────────────────────────────────────────────────────
KNOWN_CORPORATE_DOMAINS = [
    "microsoft.com", "google.com", "apple.com", "amazon.com",
    "paypal.com", "chase.com", "wellsfargo.com", "bankofamerica.com",
    "docusign.com", "adobe.com", "salesforce.com", "slack.com",
    "zoom.us", "github.com", "atlassian.com", "dropbox.com",
]

TECHNICAL_WEIGHT = 0.45
SEMANTIC_WEIGHT = 0.55

VERDICT_THRESHOLDS = {"safe": 30, "suspicious": 65}  # <30=safe, 30-65=suspicious, >65=likely_phishing

FEEDBACK_LOG_PATH = Path("feedback_log.jsonl")
SYNTHETIC_DIR = Path("synthetic_emails")

# ─── Synthetic Dataset Generator ─────────────────────────────────────────────────
def generate_synthetic_dataset(output_dir: Path = SYNTHETIC_DIR, n_legit: int = 8, n_phish: int = 8):
    """Generate clearly marked synthetic .eml files for testing only."""
    output_dir.mkdir(exist_ok=True)
    fake = Faker()
    Faker.seed(42)

    legit_templates = [
        {"subject": "Q3 Budget Review Meeting", "body": "Hi team,\n\nPlease find attached the Q3 budget review slides. The meeting is scheduled for Thursday at 2pm in Conference Room B.\n\nLet me know if you have any questions.\n\nBest regards,\nSarah Chen\nFinance Department"},
        {"subject": "Updated PTO Policy Reminder", "body": "Dear employees,\n\nThis is a friendly reminder that all PTO requests for Q4 must be submitted by November 15th through the HR portal.\n\nThank you,\nHuman Resources"},
        {"subject": "Weekly Standup Notes - Engineering", "body": "Team,\n\nHere are the notes from today's standup:\n- Backend migration 80% complete\n- Frontend bug fixes deployed to staging\n- QA testing begins Wednesday\n\nAction items are in Jira.\n\nThanks,\nMike Torres\nEngineering Lead"},
        {"subject": "Office Supplies Restocked", "body": "Hello everyone,\n\nThe supply closet has been restocked with printer paper, pens, and sticky notes. Please help us keep inventory accurate by logging large withdrawals.\n\nFacilities Team"},
        {"subject": "Congratulations on Your Work Anniversary!", "body": "Dear James,\n\nCongratulations on reaching 5 years with the company! We truly appreciate your dedication and contributions.\n\nA gift card will be sent to your mailbox this week.\n\nWarmly,\nThe People Team"},
        {"subject": "Server Maintenance Window - Saturday", "body": "IT Notice:\n\nScheduled maintenance will occur this Saturday from 2am-6am EST. Email and VPN services may experience brief interruptions.\n\nNo action required on your part.\n\nIT Operations"},
        {"subject": "New Hire Onboarding Checklist", "body": "Welcome aboard, Priya!\n\nYour onboarding checklist is attached. Please complete items 1-5 before your first day. Your buddy mentor will reach out tomorrow.\n\nExcited to have you on the team!\nTalent Acquisition"},
        {"subject": "Quarterly All-Hands Recording Available", "body": "Hi all,\n\nThe recording of yesterday's all-hands meeting is now available on the internal video portal. Slides are also posted on Confluence.\n\nCommunications Team"},
    ]

    phish_templates = [
        {"subject": "URGENT: Verify Your Account Immediately", "body": "Dear User,\n\nYour account has been flagged for suspicious activity. You MUST verify your identity within 2 hours or your account will be permanently suspended.\n\nClick here immediately: http://secure-m1crosoft-verify.com/login\n\nFailure to act will result in data loss.\n\nSecurity Team", "from_domain": "m1crosoft-security.com", "reply_to": "support@rnicrosoft-alerts.net"},
        {"subject": "Invoice #INV-2024-8834 Overdue - Payment Required", "body": "ATTENTION ACCOUNTS PAYABLE,\n\nAttached invoice #INV-2024-8834 is 15 days overdue. Wire transfer of $4,850.00 must be initiated TODAY to avoid service termination and late penalties.\n\nWire instructions:\nBank: First National Trust\nAcct: 8847291034\nRouting: 021000089\n\nConfirm payment immediately.\n\nVendor Services", "from_domain": "vend0r-services.com", "reply_to": "billing@payrnent-confirm.org"},
        {"subject": "CEO Request: Confidential Wire Transfer Needed ASAP", "body": "Hi,\n\nI'm currently in a board meeting and cannot talk. I need you to process an urgent confidential wire transfer of $12,500 to a new vendor we're acquiring. This is time-sensitive and must be completed before EOD.\n\nDo NOT discuss this with anyone else until the deal closes.\n\nReply with confirmation once initiated.\n\nDavid Morrison\nCEO", "from_domain": "cornpany-exec.com", "reply_to": "d.morrison.ceo@gmail.com"},
        {"subject": "Password Expiring in 24 Hours - Action Required", "body": "Your corporate password expires in less than 24 hours. If you do not update it NOW, you will be locked out of all systems including email, VPN, and file shares.\n\nUpdate here: http://portal-c0rp-reset.com/auth\n\nThis is mandatory. No exceptions.\n\nIT Helpdesk", "from_domain": "c0rp-it-support.com", "reply_to": "helpdesk@password-r3set.net"},
        {"subject": "Shared Document: Q4 Financial Projections.xlsx", "body": "The CFO has shared a document with you.\n\n📎 Q4_Financial_Projections_Final.xlsx\n\nYou must review and sign off before tomorrow's earnings call. Click below to access via DocuSign:\n\nhttp://d0cusign-review.com/doc/a8f3k2\n\nUrgent executive request.", "from_domain": "d0cusign-share.com", "reply_to": "noreply@docsign-verify.org"},
        {"subject": "ALERT: Unusual Sign-In Detected on Your Account", "body": "We detected a sign-in from Moscow, Russia at 3:47 AM.\n\nIf this was NOT you, secure your account IMMEDIATELY:\nhttp://g00gle-security-check.com/verify\n\nYour account will be disabled in 1 hour if no action is taken.\n\nGoogle Security Team", "from_domain": "g00gle-security.com", "reply_to": "security@gmai1n-protect.net"},
        {"subject": "Payroll Direct Deposit Update Required", "body": "Employee,\n\nOur payroll system was upgraded. ALL employees must re-enter banking details within 48 hours or next paycheck will be delayed.\n\nSubmit info: http://payr0ll-update.com/employee\n\nHR Department", "from_domain": "payr0ll-dept.com", "reply_to": "hr@payroII-confirm.com"},
        {"subject": "Legal Notice: Compliance Violation - Respond Within 1 Hour", "body": "You have been identified as non-compliant with Section 7.3 of the employee handbook. Failure to respond to this notice within ONE HOUR will result in disciplinary proceedings.\n\nAcknowledge receipt and schedule mandatory training: http://c0mpliance-hr.com/ack\n\nLegal & Compliance Office", "from_domain": "c0mpliance-office.com", "reply_to": "legal@hr-compIiance.net"},
    ]

    generated = []

    for i, tmpl in enumerate(legit_templates[:n_legit]):
        eml_content = f"""From: {fake.first_name().lower()}@examplecorp.com
To: employee@examplecorp.com
Subject: {tmpl['subject']}
Date: {fake.date_time_between(start_date='-30d', end_date='now').strftime('%a, %d %b %Y %H:%M:%S +0000')}
Authentication-Results: spf=pass dkim=pass dmarc=pass
X-Synthetic-Label: LEGITIMATE_FOR_TESTING_ONLY

{tmpl['body']}
"""
        path = output_dir / f"legit_{i+1:02d}.eml"
        path.write_text(eml_content, encoding="utf-8")
        generated.append(("legitimate", str(path)))

    for i, tmpl in enumerate(phish_templates[:n_phish]):
        from_addr = f"no-reply@{tmpl.get('from_domain', 'phishing-test.com')}"
        reply_to = tmpl.get("reply_to", "")
        auth_results = "spf=fail dkim=none dmarc=fail"
        eml_content = f"""From: {from_addr}
To: victim@examplecorp.com
Reply-To: {reply_to}
Subject: {tmpl['subject']}
Date: {fake.date_time_between(start_date='-7d', end_date='now').strftime('%a, %d %b %Y %H:%M:%S +0000')}
Authentication-Results: {auth_results}
X-Synthetic-Label: PHISHING_FOR_TESTING_ONLY

{tmpl['body']}
"""
        path = output_dir / f"phish_{i+1:02d}.eml"
        path.write_text(eml_content, encoding="utf-8")
        generated.append(("phishing", str(path)))

    return generated


# ─── Email Parser ─────────────────────────────────────────────────────────────────
def parse_eml(file_bytes: bytes) -> Dict:
    """Parse .eml file bytes into structured dict."""
    msg = BytesParser(policy=policy.default).parsebytes(file_bytes)
    headers = {k.lower(): v for k, v in msg.items()}

    body_text = ""
    if msg.is_multipart():
        for part in msg.walk():
            ct = part.get_content_type()
            if ct == "text/plain":
                payload = part.get_content()
                if isinstance(payload, str):
                    body_text += payload
    else:
        payload = msg.get_content()
        if isinstance(payload, str):
            body_text = payload

    return {
        "subject": msg.get("subject", "(no subject)"),
        "from": msg.get("from", ""),
        "to": msg.get("to", ""),
        "reply_to": msg.get("reply-to", ""),
        "date": msg.get("date", ""),
        "headers": headers,
        "body": body_text.strip(),
        "raw_headers": dict(msg.items()),
    }


# ─── Technical Analyzer ──────────────────────────────────────────────────────────
def extract_domain(address: str) -> str:
    """Extract domain from email address string."""
    match = re.search(r'@([^\s>]+)', address or "")
    return match.group(1).lower().strip(".") if match else ""


def check_auth_results(headers: Dict) -> Dict[str, Optional[bool]]:
    """Parse Authentication-Results header for SPF/DKIM/DMARC status."""
    auth_header = headers.get("authentication-results", "")
    results = {}
    for scheme in ["spf", "dkim", "dmarc"]:
        pattern = rf'{scheme}\s*=\s*(\w+)'
        match = re.search(pattern, auth_header, re.IGNORECASE)
        if match:
            val = match.group(1).lower()
            results[scheme] = val in ("pass", "ok")
        else:
            results[scheme] = None
    return results


def compute_technical_score(parsed: Dict) -> Dict:
    """Compute rule-based technical risk score (0-100)."""
    indicators = {}
    score = 0

    # Auth checks
    auth = check_auth_results(parsed["headers"])
    indicators["auth"] = auth
    for scheme, passed in auth.items():
        if passed is False:
            score += 20
        elif passed is None:
            score += 10

    # Sender vs Reply-To mismatch
    sender_domain = extract_domain(parsed["from"])
    reply_domain = extract_domain(parsed["reply_to"])
    mismatch = bool(reply_domain and sender_domain != reply_domain)
    indicators["domain_mismatch"] = {
        "sender": sender_domain,
        "reply_to": reply_domain,
        "mismatch": mismatch,
    }
    if mismatch:
        score += 25

    # Lookalike domain detection
    lookalike_hits = []
    for corp_domain in KNOWN_CORPORATE_DOMAINS:
        dist = Levenshtein.distance(sender_domain, corp_domain)
        ratio = dist / max(len(sender_domain), len(corp_domain)) if max(len(sender_domain), len(corp_domain)) > 0 else 1
        if 0 < dist <= 3 and ratio < 0.35:
            lookalike_hits.append({"domain": sender_domain, "similar_to": corp_domain, "distance": dist})
    indicators["lookalike_domains"] = lookalike_hits
    if lookalike_hits:
        score += 30

    # Cap at 100
    score = min(score, 100)
    indicators["technical_score"] = score
    return indicators


# ─── Semantic Analyzer (Offline Heuristic Stand-in for Gemini 2.0 Flash) ─────────
# NOTE: Per project constraints (no API keys, fully offline), this uses deterministic
# NLP pattern matching instead of a live LLM call. In production, replace this function
# with a Gemini 2.0 Flash API call using the prompt template documented below.

URGENCY_PATTERNS = [
    r'\burgent\b', r'\bimmediately\b', r'\basap\b', r'\bright now\b',
    r'\bwithin \d+ hours?\b', r'\bbefore eod\b', r'\btime.sensitive\b',
    r'\bexpires? (in|within)\b', r'\bact now\b', r'\bdon.t delay\b',
    r'\blimited time\b', r'\blast chance\b', r'\bfinal warning\b',
]

AUTHORITY_PATTERNS = [
    r'\bceo\b', r'\bcfo\b', r'\bexecutive\b', r'\bboard member\b',
    r'\bvp of\b', r'\bdirector of\b', r'\bhead of\b', r'\bmanaging director\b',
    r'\bsenior vice president\b', r'\bchief\b',
]

PAYMENT_CREDENTIAL_PATTERNS = [
    r'\bwire transfer\b', r'\bwiring?\b', r'\brouting number\b',
    r'\bbank account\b', r'\bacct\s*[:#]?\s*\d+', r'\bpurchase order\b',
    r'\bgift card\b', r'\bcryptocurrency\b', r'\bbitcoin\b',
    r'\bverify your (account|identity|password)\b', r'\bconfirm your\b',
    r'\bupdate your (banking|payment|login)\b', r'\bre.enter\b',
    r'\bsuspended?\b.*\baccount\b', r'\blocked out\b',
]

SECRECY_PATTERNS = [
    r'\bdo not discuss\b', r'\bconfidential\b', r'\bdo not share\b',
    r'\bkeep this private\b', r'\bdo not tell\b', r'\bnobody else\b',
    r'\bdiscreet\b', r'\boff the record\b',
]

GEMINI_PROMPT_TEMPLATE = """Analyze this email for Business Email Compromise (BEC) and phishing indicators.
Identify: (1) urgency/pressure language, (2) authority impersonation,
(3) unusual payment or credential requests, (4) secrecy/isolation tactics.
Return a social-engineering risk score 0-100 with explanation citing specific phrases.

EMAIL SUBJECT: {subject}
EMAIL BODY: {body}
"""


def compute_semantic_score(parsed: Dict) -> Dict:
    """Offline heuristic semantic analysis. Returns same schema as LLM would."""
    body_lower = parsed["body"].lower()
    subject_lower = parsed["subject"].lower()
    combined = f"{subject_lower} {body_lower}"

    findings = {"urgency": [], "authority": [], "payment_credential": [], "secrecy": []}
    triggered_phrases = []

    for pat in URGENCY_PATTERNS:
        matches = re.findall(pat, combined)
        if matches:
            findings["urgency"].extend(matches)
            triggered_phrases.extend(matches)

    for pat in AUTHORITY_PATTERNS:
        matches = re.findall(pat, combined)
        if matches:
            findings["authority"].extend(matches)
            triggered_phrases.extend(matches)

    for pat in PAYMENT_CREDENTIAL_PATTERNS:
        matches = re.findall(pat, combined)
        if matches:
            findings["payment_credential"].extend(matches)
            triggered_phrases.extend(matches)

    for pat in SECRECY_PATTERNS:
        matches = re.findall(pat, combined)
        if matches:
            findings["secrecy"].extend(matches)
            triggered_phrases.extend(matches)

    # Score calculation
    score = 0
    explanations = []
    if findings["urgency"]:
        score += min(len(findings["urgency"]) * 12, 35)
        explanations.append(f"Urgency/pressure language detected: \"{', '.join(set(findings['urgency'][:3]))}\"")
    if findings["authority"]:
        score += min(len(findings["authority"]) * 10, 25)
        explanations.append(f"Authority impersonation signals: \"{', '.join(set(findings['authority'][:3]))}\"")
    if findings["payment_credential"]:
        score += min(len(findings["payment_credential"]) * 15, 35)
        explanations.append(f"Payment/credential request: \"{', '.join(set(findings['payment_credential'][:3]))}\"")
    if findings["secrecy"]:
        score += min(len(findings["secrecy"]) * 10, 20)
        explanations.append(f"Secrecy/isolation tactic: \"{', '.join(set(findings['secrecy'][:3]))}\"")

    score = min(score, 100)
    explanation = "; ".join(explanations) if explanations else "No significant social engineering indicators detected."

    return {
        "semantic_score": score,
        "findings": findings,
        "explanation": explanation,
        "triggered_phrases": list(set(triggered_phrases)),
        "note": "Offline heuristic analysis (Gemini 2.0 Flash stand-in). Replace with live LLM call for production.",
    }


# ─── Combined Verdict ─────────────────────────────────────────────────────────────
def compute_verdict(tech_score: int, sem_score: int) -> Tuple[str, float]:
    """Combine scores into final verdict."""
    combined = (tech_score * TECHNICAL_WEIGHT) + (sem_score * SEMANTIC_WEIGHT)
    if combined < VERDICT_THRESHOLDS["safe"]:
        verdict = "✅ Safe"
    elif combined < VERDICT_THRESHOLDS["suspicious"]:
        verdict = "⚠️ Suspicious"
    else:
        verdict = "🚨 Likely Phishing"
    return verdict, round(combined, 1)


# ─── Feedback Logger ──────────────────────────────────────────────────────────────
def log_feedback(email_id: str, original_verdict: str, user_verdict: str, notes: str = ""):
    """Append feedback to JSONL log for future model evaluation."""
    entry = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "email_id": email_id,
        "original_verdict": original_verdict,
        "user_verdict": user_verdict,
        "notes": notes,
    }
    with open(FEEDBACK_LOG_PATH, "a", encoding="utf-8") as f:
        f.write(json.dumps(entry) + "\n")


def load_feedback_log() -> List[Dict]:
    if FEEDBACK_LOG_PATH.exists():
        entries = []
        for line in FEEDBACK_LOG_PATH.read_text(encoding="utf-8").strip().split("\n"):
            if line.strip():
                entries.append(json.loads(line))
        return entries
    return []


# ─── Streamlit App ────────────────────────────────────────────────────────────────
st.set_page_config(page_title="PhishGuard", page_icon="🛡️", layout="wide")

st.title("🛡️ PhishGuard — Phishing/BEC Triage Aid")
st.caption(
    "⚠️ **Disclaimer:** This is a detection/triage aid for educational and testing purposes only. "
    "It is NOT an autonomous blocking system. Real deployment requires integration with an enterprise "
    "email security gateway. All analysis runs 100% offline — no API keys, no cloud services."
)

# Sidebar
with st.sidebar:
    st.header("Configuration")
    tech_w = st.slider("Technical Weight", 0.0, 1.0, TECHNICAL_WEIGHT, 0.05)
    sem_w = st.slider("Semantic Weight", 0.0, 1.0, SEMANTIC_WEIGHT, 0.05)
    st.caption(f"Weights normalized: Tech={tech_w/(tech_w+sem_w):.2f}, Sem={sem_w/(tech_w+sem_w):.2f}")

    st.divider()
    if st.button("🔄 Generate Synthetic Test Emails"):
        with st.spinner("Generating synthetic dataset..."):
            generated = generate_synthetic_dataset()
        st.success(f"Generated {len(generated)} synthetic .eml files in `{SYNTHETIC_DIR}/`")
        st.info("These are clearly labeled FOR TESTING ONLY.")

    st.divider()
    feedback_count = len(load_feedback_log())
    st.metric("Feedback Entries Logged", feedback_count)

    st.divider()
    st.markdown("### Scoring Methodology")
    st.markdown("""
    - **Technical (rule-based):** SPF/DKIM/DMARC failures (+20 each), missing auth (+10), 
      sender/reply-to mismatch (+25), lookalike domain (+30). Max 100.
    - **Semantic (heuristic):** Urgency patterns, authority signals, payment/credential requests, 
      secrecy tactics. Weighted occurrence scoring. Max 100.
    - **Combined:** Weighted sum → Safe (<30) | Suspicious (30–65) | Likely Phishing (>65)
    """)

# Main content tabs
tab_inbox, tab_upload, tab_feedback = st.tabs(["📬 Inbox Triage", "📤 Analyze Single Email", "📋 Feedback Log"])

# ── State management ──
if "analyzed_emails" not in st.session_state:
    st.session_state.analyzed_emails = []


def analyze_email(file_bytes: bytes, filename: str) -> Dict:
    parsed = parse_eml(file_bytes)
    tech = compute_technical_score(parsed)
    sem = compute_semantic_score(parsed)
    norm_tech = tech_w / (tech_w + sem_w)
    norm_sem = sem_w / (tech_w + sem_w)
    verdict, combined = compute_verdict(tech["technical_score"], sem["semantic_score"])
    # Recompute with normalized weights
    combined = round(tech["technical_score"] * norm_tech + sem["semantic_score"] * norm_sem, 1)
    if combined < VERDICT_THRESHOLDS["safe"]:
        verdict = "✅ Safe"
    elif combined < VERDICT_THRESHOLDS["suspicious"]:
        verdict = "⚠️ Suspicious"
    else:
        verdict = "🚨 Likely Phishing"

    email_id = hashlib.sha256(file_bytes).hexdigest()[:12]
    return {
        "id": email_id,
        "filename": filename,
        "subject": parsed["subject"],
        "from": parsed["from"],
        "reply_to": parsed["reply_to"],
        "date": parsed["date"],
        "body": parsed["body"],
        "technical": tech,
        "semantic": sem,
        "verdict": verdict,
        "combined_score": combined,
    }


# ── Tab: Inbox Triage ──
with tab_inbox:
    st.subheader("Batch Analyze Synthetic/Test Emails")

    col_btn1, col_btn2 = st.columns([1, 3])
    with col_btn1:
        if st.button("Load Synthetic Emails"):
            if not SYNTHETIC_DIR.exists():
                st.warning("No synthetic emails found. Click 'Generate Synthetic Test Emails' in the sidebar first.")
            else:
                eml_files = sorted(SYNTHETIC_DIR.glob("*.eml"))
                if not eml_files:
                    st.warning("No .eml files found in synthetic_emails/")
                else:
                    st.session_state.analyzed_emails = []
                    for fp in eml_files:
                        result = analyze_email(fp.read_bytes(), fp.name)
                        st.session_state.analyzed_emails.append(result)
                    st.success(f"Analyzed {len(eml_files)} emails")

    if st.session_state.analyzed_emails:
        # Summary metrics
        verdicts = [e["verdict"] for e in st.session_state.analyzed_emails]
        m1, m2, m3 = st.columns(3)
        m1.metric("✅ Safe", verdicts.count("✅ Safe"))
        m2.metric("⚠️ Suspicious", verdicts.count("⚠️ Suspicious"))
        m3.metric("🚨 Likely Phishing", verdicts.count("🚨 Likely Phishing"))

        st.divider()

        # Inbox list + detail panel
        list_col, detail_col = st.columns([1, 2])

        with list_col:
            st.markdown("**Email List**")
            for idx, email in enumerate(st.session_state.analyzed_emails):
                badge_color = {"✅ Safe": "green", "⚠️ Suspicious": "orange", "🚨 Likely Phishing": "red"}
                color = badge_color.get(email["verdict"], "gray")
                label = f"{email['verdict']} | {email['subject'][:45]}..."
                if st.button(label, key=f"email_{idx}", use_container_width=True):
                    st.session_state.selected_email_idx = idx

        with detail_col:
            sel_idx = st.session_state.get("selected_email_idx", None)
            if sel_idx is not None and sel_idx < len(st.session_state.analyzed_emails):
                email = st.session_state.analyzed_emails[sel_idx]
                st.markdown(f"### {email['subject']}")
                st.caption(f"From: {email['from']} | Reply-To: {email['reply_to']} | Date: {email['date']}")
                st.badge(email["verdict"])
                st.progress(email["combined_score"] / 100)
                st.caption(f"Combined Score: {email['combined_score']}/100")

                tech_detail, sem_detail = st.columns(2)

                with tech_detail:
                    st.markdown("#### 🔧 Technical Indicators")
                    auth = email["technical"]["auth"]
                    for scheme, passed in auth.items():
                        icon = "✅" if passed else ("❌" if passed is False else "❓")
                        st.markdown(f"{icon} **{scheme.upper()}**: {'Pass' if passed else ('Fail' if passed is False else 'Not Found')}")

                    dm = email["technical"]["domain_mismatch"]
                    if dm["mismatch"]:
                        st.error(f"⚠️ Domain Mismatch: Sender=`{dm['sender']}` ≠ Reply-To=`{dm['reply_to']}`")
                    else:
                        st.success(f"✅ Domains match: `{dm['sender']}`")

                    if email["technical"]["lookalike_domains"]:
                        for hit in email["technical"]["lookalike_domains"]:
                            st.error(f"🔍 Lookalike: `{hit['domain']}` ≈ `{hit['similar_to']}` (dist={hit['distance']})")
                    else:
                        st.success("✅ No lookalike domains detected")

                    st.metric("Technical Score", f"{email['technical']['technical_score']}/100")

                with sem_detail:
                    st.markdown("#### 🧠 Semantic Analysis")
                    st.info(email["semantic"]["explanation"])
                    if email["semantic"]["triggered_phrases"]:
                        st.markdown("**Triggered phrases:**")
                        for phrase in email["semantic"]["triggered_phrases"][:8]:
                            st.markdown(f"- `{phrase}`")
                    st.metric("Semantic Score", f"{email['semantic']['semantic_score']}/100")
                    st.caption(email["semantic"]["note"])

                st.divider()
                st.markdown("#### 👤 Confirm / Reject Verdict")
                fb_col1, fb_col2 = st.columns(2)
                with fb_col1:
                    if st.button("✅ Confirm Verdict", key=f"confirm_{sel_idx}"):
                        log_feedback(email["id"], email["verdict"], "confirmed")
                        st.toast("Feedback logged: Confirmed")
                with fb_col2:
                    if st.button("❌ Reject Verdict", key=f"reject_{sel_idx}"):
                        log_feedback(email["id"], email["verdict"], "rejected")
                        st.toast("Feedback logged: Rejected")
            else:
                st.info("👈 Select an email from the list to view detailed analysis.")
    else:
        st.info("Load synthetic emails or upload individual .eml files to begin triage.")


# ── Tab: Upload Single Email ──
with tab_upload:
    st.subheader("Upload & Analyze a Single .eml File")
    uploaded = st.file_uploader("Choose .eml file", type=["eml"], key="single_upload")
    if uploaded:
        result = analyze_email(uploaded.read(), uploaded.name)
        st.session_state.analyzed_emails.append(result)
        st.session_state.selected_email_idx = len(st.session_state.analyzed_emails) - 1
        st.success("Analysis complete. Switch to 'Inbox Triage' tab to view results.")


# ── Tab: Feedback Log ──
with tab_feedback:
    st.subheader("Human Feedback Log")
    st.caption("Entries logged via Confirm/Reject buttons. Use this labeled dataset for future model evaluation.")
    feedback_entries = load_feedback_log()
    if feedback_entries:
        df = pd.DataFrame(feedback_entries)
        st.dataframe(df, use_container_width=True)
        csv = df.to_csv(index=False).encode("utf-8")
        st.download_button("Download Feedback CSV", csv, "phishguard_feedback.csv", "text/csv")
    else:
        st.info("No feedback entries yet. Analyze emails and use Confirm/Reject buttons to build your labeled dataset.")