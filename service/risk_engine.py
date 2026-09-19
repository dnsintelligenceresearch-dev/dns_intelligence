from service.email_security import analyze_email_security


# ---------------------------------------------------------
# Risk Penalties
# ---------------------------------------------------------

RISK_PENALTIES = {
    "mx": {
        "CONFIGURED": 0,
        "NO_MAIL": 0,
        "MISSING": 20
    },

    "spf": {
        "STRONG": 0,
        "WEAK": 15,
        "MISSING": 25,
        "CRITICAL": 30
    },

    "dkim": {
        "STRONG": 0,
        "WEAK": 10,
        "MISSING": 20,
        "UNKNOWN": 15
    },

    "dmarc": {
        "STRONG": 0,
        "GOOD": 5,
        "WEAK": 20,
        "MISSING": 30
    }
}


# ---------------------------------------------------------
# Risk Level
# ---------------------------------------------------------

def determine_risk_level(score, findings):
    """
    Determine overall risk using the score and
    the severity of individual findings.

    If the score is None, the assessment is
    considered undetermined because the required
    DNS information could not be reliably obtained.
    """

    # -----------------------------------------------------
    # Unknown / incomplete assessment
    # -----------------------------------------------------

    if score is None:
        return "UNDETERMINED"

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

    # -----------------------------------------------------
    # Undetermined
    # -----------------------------------------------------

    if risk_level == "UNDETERMINED":

        summary = (
            "The email security posture could not be reliably "
            "determined because one or more required DNS checks "
            "could not be completed."
        )

    elif risk_level == "LOW":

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

    If one or more required DNS checks have an UNKNOWN posture,
    a definitive security score cannot be calculated.

    In that case:
        score = None
        risk_level = UNDETERMINED
    """

    # -----------------------------------------------------
    # Check for UNKNOWN posture
    # -----------------------------------------------------

    unknown_checks = [
        check_name
        for check_name, check_posture in posture.items()
        if check_posture == "UNKNOWN"
    ]

    # -----------------------------------------------------
    # Do not calculate a definitive score when DNS checks
    # could not be reliably completed.
    # -----------------------------------------------------

    if unknown_checks:

        return {
            "score": None,
            "risk_level": "UNDETERMINED",
            "penalties": {},
            "unknown_checks": unknown_checks
        }

    # -----------------------------------------------------
    # Normal score calculation
    # -----------------------------------------------------

    score = 100
    penalties = {}

    for check_name, check_posture in posture.items():

        check_penalties = RISK_PENALTIES.get(
            check_name,
            {}
        )

        penalty = check_penalties.get(
            check_posture,
            0
        )

        penalties[check_name] = penalty

        score -= penalty

    # Never allow score below zero
    score = max(score, 0)

    # Determine risk level
    risk_level = determine_risk_level(
        score,
        findings
    )

    return {
        "score": score,
        "risk_level": risk_level,
        "penalties": penalties,
        "unknown_checks": []
    }


# ---------------------------------------------------------
# Main Risk Analysis
# ---------------------------------------------------------

def analyze_email_risk(domain, dkim_selector=None):
    """
    Run email security analysis and convert the result
    into an overall risk assessment.

    dkim_selector is optional.
    If provided, the DKIM analyzer checks that selector directly.
    If not provided, automatic DKIM selector discovery is used.
    """

    security_result = analyze_email_security(
        domain,
        dkim_selector
    )

    posture = security_result.get(
        "posture",
        {}
    )

    findings = security_result.get(
        "findings",
        []
    )

    # -----------------------------------------------------
    # Calculate overall score
    # -----------------------------------------------------

    score_result = calculate_score(
        posture,
        findings
    )

    # -----------------------------------------------------
    # Create human-readable summary
    # -----------------------------------------------------

    summary = create_summary(
        score_result["score"],
        score_result["risk_level"],
        posture
    )

    # -----------------------------------------------------
    # Return final result
    # -----------------------------------------------------

    return {
        "domain": domain,

        "score": score_result["score"],

        "risk_level": score_result["risk_level"],

        "posture": posture,

        "checks": security_result.get("checks", {}),

        "penalties": score_result["penalties"],

        "unknown_checks": score_result.get(
            "unknown_checks",
            []
        ),

        "findings": findings,

        "finding_count": len(findings),

        "summary": summary["summary"]
    }
