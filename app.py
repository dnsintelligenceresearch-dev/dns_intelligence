from flask import Flask, request, jsonify, send_from_directory
from service.risk_engine import analyze_email_risk
import os
from flask import send_file
from io import BytesIO
from service.report_generator import generate_email_security_report

app = Flask(__name__)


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


# ---------------------------------------------------------
# Run Application
# ---------------------------------------------------------

if __name__ == "__main__":
    app.run(debug=True)
