from service.email_security import analyze_email_security


# ---------------------------------------------------------
# Risk Penalties
# ---------------------------------------------------------

RISK_PENALTIES = {
    "mx": {
        "CONFIGURED": 0,
        "NO_MAIL": 0,
        "MISSING": 20,
        "UNKNOWN": 0
    },

    "spf": {
        "STRONG": 0,
        "WEAK": 15,
        "MISSING": 25,
        "CRITICAL": 30,
        "UNKNOWN": 0
    },

    "dmarc": {
        "STRONG": 0,
        "GOOD": 5,
        "WEAK": 20,
        "MISSING": 30,
        "UNKNOWN": 0
    }
}


# ---------------------------------------------------------
# Risk Level
# ---------------------------------------------------------

def determine_risk_level(score, findings):
    """
    Determine overall risk using the score and
    the severity of individual findings.
    """

    severities = [
        finding.get("severity", "").upper()
        for finding in findings
    ]

    # Critical finding should never result in LOW risk
    if "CRITICAL" in severities:
        return "CRITICAL"

    # High finding should not be classified as LOW
    if "HIGH" in severities:
        if score >= 70:
            return "MEDIUM"
        return "HIGH"

    if score >= 90:
        return "LOW"

    if score >= 70:
        return "MEDIUM"

    if score >= 40:
        return "HIGH"

    return "CRITICAL"


# ---------------------------------------------------------
# Risk Summary
# ---------------------------------------------------------

def create_summary(score, risk_level, posture):
    """
    Create a simple human-readable security summary.
    """

    if risk_level == "LOW":
        summary = (
            "The domain has a strong overall email security "
            "configuration with limited identified weaknesses."
        )

    elif risk_level == "MEDIUM":
        summary = (
            "The domain has a generally functional email security "
            "configuration, but some weaknesses should be reviewed."
        )

    elif risk_level == "HIGH":
        summary = (
            "The domain has significant email security weaknesses "
            "that should be addressed."
        )

    else:
        summary = (
            "The domain has serious email security weaknesses "
            "that require attention."
        )

    return {
        "score": score,
        "risk_level": risk_level,
        "summary": summary
    }


# ---------------------------------------------------------
# Calculate Score
# ---------------------------------------------------------

def calculate_score(posture, findings):
    """
    Calculate an email security score starting from 100.
    """

    score = 100
    penalties = {}

    for check_name, check_posture in posture.items():

        check_penalties = RISK_PENALTIES.get(check_name, {})

        penalty = check_penalties.get(check_posture, 0)

        penalties[check_name] = penalty

        score -= penalty

    # Never allow score below zero
    score = max(score, 0)

    risk_level = determine_risk_level(
        score,
        findings
    )

    return {
        "score": score,
        "risk_level": risk_level,
        "penalties": penalties
    }


# ---------------------------------------------------------
# Main Risk Analysis
# ---------------------------------------------------------

def analyze_email_risk(domain):
    """
    Run email security analysis and convert the result
    into an overall risk assessment.
    """

    security_result = analyze_email_security(domain)

    posture = security_result.get("posture", {})

    findings = security_result.get("findings", [])

    score_result = calculate_score(
        posture,
        findings
    )

    summary = create_summary(
        score_result["score"],
        score_result["risk_level"],
        posture
    )

    return {
        "domain": domain,

        "score": score_result["score"],

        "risk_level": score_result["risk_level"],

        "posture": posture,

        "penalties": score_result["penalties"],

        "findings": findings,

        "finding_count": len(findings),

        "summary": summary["summary"]
    }
