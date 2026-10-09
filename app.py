from flask import Flask, request, jsonify, send_from_directory
from service.risk_engine import analyze_email_risk
import os
from flask import send_file
from io import BytesIO
from service.report_generator import generate_email_security_report
import smtplib
from email.message import EmailMessage
from email.utils import formataddr
import resend

app = Flask(__name__)
# ---------------------------------------------------------
# Email Notification Configuration
# ---------------------------------------------------------

SMTP_HOST = os.environ.get(
    "SMTP_HOST",
    "smtp.hostinger.com"
)

SMTP_PORT = int(
    os.environ.get(
        "SMTP_PORT",
        "587"
    )
)

SMTP_USERNAME = os.environ.get("SMTP_USERNAME")
SMTP_PASSWORD = os.environ.get("SMTP_PASSWORD")

NOTIFICATION_EMAIL = os.environ.get(
    "NOTIFICATION_EMAIL",
    "admin@dnsintelligence.net"
)

SENDER_EMAIL = os.environ.get(
    "SENDER_EMAIL",
    "admin@dnsintelligence.net"
)

SENDER_NAME = "DNS Intelligence"
# ---------------------------------------------------------
# Resend Configuration
# ---------------------------------------------------------

RESEND_API_KEY = os.environ.get(
    "RESEND_API_KEY"
)

RESEND_SENDER_EMAIL = os.environ.get(
    "RESEND_SENDER_EMAIL",
    "admin@dnsintelligence.net"
)
# =========================================================
# Send Assessment Lead Notification via Resend
# =========================================================

def send_assessment_lead_notification_resend(lead):

    if not RESEND_API_KEY:

        print(
            "Resend API key is not configured."
        )

        return False

    audit = lead.get(
        "audit",
        {}
    )

    subject = (
        f"New Email Security Assessment Lead - "
        f"{lead.get('business_name', 'Unknown Business')}"
    )

    body = f"""
NEW EMAIL SECURITY ASSESSMENT LEAD
========================================

Business Name:
{lead.get('business_name', '')}

Business Email:
{lead.get('email', '')}

Domain:
{lead.get('domain', '')}

Help Needed:
{lead.get('help_type', '')}

Message:
{lead.get('message', '')}

EMAIL SECURITY AUDIT
========================================

Score:
{audit.get('score', 'N/A')}/100

Risk Level:
{audit.get('risk_level', 'N/A')}

MX:
{audit.get('mx', 'N/A')}

SPF:
{audit.get('spf', 'N/A')}

DKIM:
{audit.get('dkim', 'N/A')}

DMARC:
{audit.get('dmarc', 'N/A')}

========================================

This lead was submitted through
DNS Intelligence Email Security Auditor.
"""

    try:

        resend.api_key = RESEND_API_KEY

        params = {
            "from": f"DNS Intelligence <{RESEND_SENDER_EMAIL}>",
            "to": ["admin@dnsintelligence.net"],
            "subject": subject,
            "text": body
        }

        response = resend.Emails.send(
            params
        )

        print(
            "Assessment lead notification sent via Resend:",
            response
        )

        return True

    except Exception as e:

        print(
            "Resend notification failed:",
            str(e)
        )

        return False


# ---------------------------------------------------------
# Home / Health Check
# ---------------------------------------------------------

@app.route("/")
def home():
    return send_from_directory(
        "email_security_audit",
        "email_security_audit.html"
    )


# ---------------------------------------------------------
# Email Security Audit Page
# ---------------------------------------------------------

@app.route("/email-security")
def email_security_page():

    return send_from_directory(
        "email_security_audit",
        "email_security_audit.html"
    )


# ---------------------------------------------------------
# Email Security Audit Static Files
# ---------------------------------------------------------

@app.route("/email-security/<path:filename>")
def email_security_static(filename):

    return send_from_directory(
        "email_security_audit",
        filename
    )


# ---------------------------------------------------------
# Email Security API
# ---------------------------------------------------------

@app.route("/api/email-security", methods=["POST"])
def email_security():

    try:

        data = request.get_json()

        if not data:
            return jsonify({
                "status": "error",
                "error": "Request body must contain JSON."
            }), 400

        # -------------------------------------------------
        # Get domain
        # -------------------------------------------------

        domain = data.get("domain")

        if not domain:
            return jsonify({
                "status": "error",
                "error": "Domain is required."
            }), 400

        domain = domain.strip().lower()

        # -------------------------------------------------
        # Get optional DKIM selector
        # -------------------------------------------------

        dkim_selector = data.get("dkim_selector")

        if dkim_selector:
            dkim_selector = dkim_selector.strip().lower()

        # -------------------------------------------------
        # Run email security analysis
        # -------------------------------------------------

        result = analyze_email_risk(
            domain,
            dkim_selector
        )

        return jsonify({
            "status": "success",
            "result": result
        })

    except Exception as e:

        return jsonify({
            "status": "error",
            "error": "Email security analysis failed.",
            "details": str(e)
        }), 500
    # =========================================================
# Professional Email Security Report
# =========================================================

@app.route("/api/email-security/report", methods=["POST"])
def generate_email_security_report_pdf():

    try:

        # -------------------------------------------------
        # Get request data
        # -------------------------------------------------

        data = request.get_json()

        if not data:
            return jsonify({
                "status": "error",
                "error": "No report data provided."
            }), 400

        # -------------------------------------------------
        # Get audit result
        # -------------------------------------------------

        result = data.get("result")

        if not result:
            return jsonify({
                "status": "error",
                "error": "Audit result is required."
            }), 400

        # -------------------------------------------------
        # Get domain
        # -------------------------------------------------

        domain = result.get("domain")

        if not domain:
            return jsonify({
                "status": "error",
                "error": "Audited domain is missing."
            }), 400

        # -------------------------------------------------
        # Generate PDF
        # -------------------------------------------------

        pdf_buffer = generate_email_security_report(result)

        # -------------------------------------------------
        # Ensure buffer is at beginning
        # -------------------------------------------------

        pdf_buffer.seek(0)

        # -------------------------------------------------
        # Create safe filename
        # -------------------------------------------------

        safe_domain = (
            domain
            .replace("https://", "")
            .replace("http://", "")
            .replace("/", "_")
            .replace("\\", "_")
            .replace(":", "_")
        )

        filename = (
            f"{safe_domain}_email_security_report.pdf"
        )

        # -------------------------------------------------
        # Return PDF as browser download
        # -------------------------------------------------

        return send_file(
            pdf_buffer,
            mimetype="application/pdf",
            as_attachment=True,
            download_name=filename
        )

    except Exception as e:

        print(
            "Professional report generation error:",
            str(e)
        )

        return jsonify({
            "status": "error",
            "error": "Unable to generate the professional report."
        }), 500
    # =========================================================
# Send Professional Assessment Lead Notification
# =========================================================

def send_assessment_lead_notification(lead):

    if not SMTP_USERNAME or not SMTP_PASSWORD:
        print("SMTP credentials are not configured.")
        return False

    audit = lead.get("audit", {})

    subject = (
        f"New Email Security Assessment Lead - "
        f"{lead.get('business_name', 'Unknown Business')}"
    )

    body = f"""
NEW EMAIL SECURITY ASSESSMENT LEAD
========================================

Business Name:
{lead.get('business_name', '')}

Business Email:
{lead.get('email', '')}

Domain:
{lead.get('domain', '')}

Help Needed:
{lead.get('help_type', '')}

Message:
{lead.get('message', '')}

EMAIL SECURITY AUDIT
========================================

Score:
{audit.get('score', 'N/A')}/100

Risk Level:
{audit.get('risk_level', 'N/A')}

MX:
{audit.get('mx', 'N/A')}

SPF:
{audit.get('spf', 'N/A')}

DKIM:
{audit.get('dkim', 'N/A')}

DMARC:
{audit.get('dmarc', 'N/A')}

========================================
This lead was submitted through
DNS Intelligence Email Security Auditor.
"""

    message = EmailMessage()

    message["Subject"] = subject
    message["From"] = formataddr((SENDER_NAME, SENDER_EMAIL))
    message["To"] = NOTIFICATION_EMAIL
    message["Reply-To"] = lead.get("email", "")

    message.set_content(body)

    try:

        with smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=20) as server:

            server.starttls()

            server.login(
                SMTP_USERNAME,
                SMTP_PASSWORD
            )

            server.send_message(message)

        print("Assessment lead notification email sent successfully.")

        return True

    except Exception as e:

        print(
            "Assessment lead notification email failed:",
            str(e)
        )

        return False

# =========================================================
# Professional Email Security Assessment Lead
# =========================================================

@app.route("/api/email-security/assessment", methods=["POST"])
def submit_email_security_assessment():

    try:

        # -------------------------------------------------
        # Get request data
        # -------------------------------------------------

        data = request.get_json()

        if not data:
            return jsonify({
                "status": "error",
                "error": "Request body must contain JSON."
            }), 400


        # -------------------------------------------------
        # Get lead information
        # -------------------------------------------------

        business_name = data.get("business_name", "").strip()
        email = data.get("email", "").strip().lower()
        domain = data.get("domain", "").strip().lower()
        help_type = data.get("help_type", "").strip()
        message = data.get("message", "").strip()


        # -------------------------------------------------
        # Validate required fields
        # -------------------------------------------------

        if not business_name:
            return jsonify({
                "status": "error",
                "error": "Business name is required."
            }), 400

        if not email:
            return jsonify({
                "status": "error",
                "error": "Business email is required."
            }), 400

        if not domain:
            return jsonify({
                "status": "error",
                "error": "Domain is required."
            }), 400

        if not help_type:
            return jsonify({
                "status": "error",
                "error": "Please select what you need help with."
            }), 400


        # -------------------------------------------------
        # Get audit information
        # -------------------------------------------------

        audit = data.get("audit")

        if not audit:
            return jsonify({
                "status": "error",
                "error": "Audit information is required."
            }), 400


        # -------------------------------------------------
        # Extract useful audit information
        # -------------------------------------------------

        score = audit.get("score")
        risk_level = audit.get("risk_level")

        posture = audit.get("posture") or {}

        mx_status = posture.get("mx")
        spf_status = posture.get("spf")
        dkim_status = posture.get("dkim")
        dmarc_status = posture.get("dmarc")


        # -------------------------------------------------
        # Temporary lead handling
        # -------------------------------------------------

        lead = {
            "business_name": business_name,
            "email": email,
            "domain": domain,
            "help_type": help_type,
            "message": message,
            "audit": {
                "score": score,
                "risk_level": risk_level,
                "mx": mx_status,
                "spf": spf_status,
                "dkim": dkim_status,
                "dmarc": dmarc_status
            }
        }

        # Send lead notification email
        send_assessment_lead_notification_resend(lead)

        # Log lead to server console for testing.
        print("========================================")
        print("NEW EMAIL SECURITY ASSESSMENT LEAD")
        print("========================================")
        print(lead)
        print("========================================")

        # -------------------------------------------------
        # Return success
        # -------------------------------------------------

        return jsonify({
            "status": "success",
            "message": "Your assessment request has been received."
        })

    except Exception as e:

        print(
            "Assessment lead submission error:",
            str(e)
        )

        return jsonify({
            "status": "error",
            "error": "Unable to submit assessment request."
        }), 500


# ---------------------------------------------------------
# Run Application
# ---------------------------------------------------------

if __name__ == "__main__":
    app.run(debug=True)
