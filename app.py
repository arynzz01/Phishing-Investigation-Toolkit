
import streamlit as st
import re
import hashlib
import ipaddress
import json
import email
from email import policy
from email.parser import BytesParser
from urllib.parse import urlparse
from datetime import datetime, timezone

st.set_page_config(
    page_title="Phishing Investigation Toolkit",
    page_icon="🛡️",
    layout="wide"
)

st.title("🛡️ Phishing Investigation Toolkit")
st.caption("SOC Analyst Email Investigation | IOC Extraction | Threat Assessment")

st.sidebar.title("Investigation Toolkit")
st.sidebar.info("Upload an .eml file for offline analysis.")
st.sidebar.caption("No email is sent to external services.")

SUSPICIOUS_WORDS = [
    "urgent", "verify your account", "password expired",
    "click here", "suspended", "invoice attached",
    "payment failed", "confirm your identity",
    "account locked", "immediate action"
]

URL_PATTERN = re.compile(r'https?://[^\s<>"\']+', re.I)
EMAIL_PATTERN = re.compile(
    r'[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}'
)


def extract_domain(address):
    addresses = EMAIL_PATTERN.findall(address or "")
    if not addresses:
        return ""
    return addresses[0].split("@")[-1].lower()


def analyze_email(file_bytes):
    msg = BytesParser(policy=policy.default).parsebytes(file_bytes)

    sender = str(msg.get("From", ""))
    reply_to = str(msg.get("Reply-To", ""))
    return_path = str(msg.get("Return-Path", ""))
    subject = str(msg.get("Subject", ""))

    body_parts = []
    attachments = []

    for part in msg.walk():
        if part.is_multipart():
            continue

        payload = part.get_payload(decode=True) or b""
        filename = part.get_filename()

        if filename:
            attachments.append({
                "filename": filename,
                "content_type": part.get_content_type(),
                "size_bytes": len(payload),
                "sha256": hashlib.sha256(payload).hexdigest()
            })

        elif part.get_content_type() in ("text/plain", "text/html"):
            body_parts.append(
                payload.decode(
                    part.get_content_charset() or "utf-8",
                    errors="replace"
                )
            )

    body = "\n".join(body_parts)
    content = subject + "\n" + body

    urls = sorted(set(URL_PATTERN.findall(content)))

    domains = []
    for url in urls:
        try:
            domain = urlparse(url).hostname
            if domain:
                domains.append(domain.lower())
        except ValueError:
            pass

    domains = sorted(set(domains))

    raw_ips = sorted(set(re.findall(
        r'\b(?:\d{1,3}\.){3}\d{1,3}\b', content
    )))

    ips = []
    for ip in raw_ips:
        try:
            ips.append(ipaddress.ip_address(ip).compressed)
        except ValueError:
            pass

    sender_domain = extract_domain(sender)
    reply_domain = extract_domain(reply_to)
    return_domain = extract_domain(return_path)

    authentication = {}
    for header in msg.get_all("Authentication-Results", []):
        for mechanism in ("spf", "dkim", "dmarc"):
            match = re.search(
                rf'\b{mechanism}\s*=\s*([a-zA-Z0-9_-]+)',
                str(header),
                re.I
            )
            if match:
                authentication[mechanism.upper()] = match.group(1).lower()

    findings = []
    score = 0

    if reply_domain and sender_domain and reply_domain != sender_domain:
        findings.append("Reply-To domain differs from sender domain")
        score += 30

    if return_domain and sender_domain and return_domain != sender_domain:
        findings.append("Return-Path domain differs from sender domain")
        score += 15

    if not sender:
        findings.append("Sender address is missing")
        score += 15

    if not subject:
        findings.append("Email subject is missing")
        score += 5

    matched_words = [
        word for word in SUSPICIOUS_WORDS
        if word in content.lower()
    ]

    if matched_words:
        findings.append("Suspicious language: " + ", ".join(matched_words))
        score += min(25, len(matched_words) * 5)

    if urls:
        findings.append("URLs require investigation")
        score += min(20, len(urls) * 5)

    if attachments:
        findings.append("Email contains file attachments")
        score += 10

    for mechanism, status in authentication.items():
        if status in ("fail", "softfail", "permerror", "temperror"):
            findings.append(f"{mechanism} authentication result: {status}")
            score += 15

    score = min(score, 100)

    if score >= 60:
        verdict = "HIGH RISK"
    elif score >= 30:
        verdict = "MEDIUM RISK"
    else:
        verdict = "LOW RISK"

    return {
        "sender": sender,
        "reply_to": reply_to or "Not provided",
        "return_path": return_path or "Not provided",
        "subject": subject or "No subject",
        "sender_domain": sender_domain,
        "reply_domain": reply_domain,
        "urls": urls,
        "domains": domains,
        "ips": ips,
        "attachments": attachments,
        "authentication": authentication,
        "matched_words": matched_words,
        "findings": findings,
        "score": score,
        "verdict": verdict,
        "analyzed_at": datetime.now(timezone.utc).isoformat()
    }


uploaded_file = st.file_uploader(
    "Upload email evidence (.eml)",
    type=["eml"]
)

if uploaded_file:

    try:
        result = analyze_email(uploaded_file.getvalue())

        st.divider()
        st.subheader("Investigation Overview")

        c1, c2, c3, c4 = st.columns(4)
        c1.metric("Risk Score", f"{result['score']}/100")
        c2.metric("Assessment", result["verdict"])
        c3.metric("URLs Found", len(result["urls"]))
        c4.metric("Attachments", len(result["attachments"]))

        st.progress(result["score"] / 100)

        st.subheader("Email Header Analysis")

        st.write("**From:**", result["sender"])
        st.write("**Reply-To:**", result["reply_to"])
        st.write("**Return-Path:**", result["return_path"])
        st.write("**Subject:**", result["subject"])
        st.write("**Sender Domain:**", result["sender_domain"] or "Unavailable")

        st.subheader("Authentication Results")

        if result["authentication"]:
            st.json(result["authentication"])
        else:
            st.info(
                "No SPF/DKIM/DMARC results found in Authentication-Results header. "
                "This does not prove authentication failure."
            )

        st.subheader("Investigation Findings")

        if result["findings"]:
            for finding in result["findings"]:
                st.warning(finding)
        else:
            st.success("No configured suspicious indicators detected.")

        st.subheader("IOC Extraction")

        tab1, tab2, tab3 = st.tabs(["URLs", "Domains", "IP Addresses"])

        with tab1:
            st.json(result["urls"])

        with tab2:
            st.json(result["domains"])

        with tab3:
            st.json(result["ips"])

        st.subheader("Attachment Analysis")

        if result["attachments"]:
            st.dataframe(
                result["attachments"],
                use_container_width=True
            )
        else:
            st.info("No attachments found.")

        st.caption(
            "SHA256 hashes identify attachment content; they do not establish malware."
        )

        report = json.dumps(result, indent=4)

        st.subheader("Investigation Report")

        col1, col2 = st.columns(2)

        with col1:
            st.download_button(
                "Download JSON Report",
                report,
                file_name="phishing_investigation_report.json",
                mime="application/json",
                use_container_width=True
            )

        with col2:
            text_report = (
                "PHISHING INVESTIGATION REPORT\n"
                "================================\n"
                f"Analyzed: {result['analyzed_at']}\n"
                f"Sender: {result['sender']}\n"
                f"Reply-To: {result['reply_to']}\n"
                f"Subject: {result['subject']}\n"
                f"Risk Score: {result['score']}/100\n"
                f"Verdict: {result['verdict']}\n"
                f"URLs: {result['urls']}\n"
                f"Domains: {result['domains']}\n"
                f"IPs: {result['ips']}\n"
                f"Authentication: {result['authentication']}\n"
                f"Findings: {result['findings']}\n"
                f"Attachments: {result['attachments']}\n"
                "\nHuman validation is required."
            )

            st.download_button(
                "Download TXT Report",
                text_report,
                file_name="phishing_investigation_report.txt",
                mime="text/plain",
                use_container_width=True
            )

    except Exception as error:
        st.error(f"Email analysis failed: {error}")

else:
    st.info("Upload an .eml file to start an investigation.")

st.divider()
st.caption(
    "Independent SOC portfolio project | "
    "Offline heuristic analysis | Human validation required"
)
