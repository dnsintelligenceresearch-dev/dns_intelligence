from flask import Flask, request, jsonify, send_from_directory
from service.risk_engine import analyze_email_risk

import os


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


# ---------------------------------------------------------
# Run Application
# ---------------------------------------------------------

if __name__ == "__main__":
    app.run(debug=True)
