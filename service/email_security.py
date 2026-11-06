from service.dns_service import lookup_mx, lookup_spf, lookup_txt
from service.dkim_service import analyze_dkim


# ---------------------------------------------------------
# Helper: Create a Security Finding
# ---------------------------------------------------------

def create_finding(
    category,
    title,
    severity,
    risk,
    description,
    recommendation
):
    return {
        "category": category,
        "title": title,
        "severity": severity,
        "risk": risk,
        "description": description,
        "recommendation": recommendation
    }


# ---------------------------------------------------------
# MX Analysis
# ---------------------------------------------------------

def analyze_mx(domain):
    result = lookup_mx(domain)

    if result["status"] == "error":
        return {
            "status": "error",
            "posture": "UNKNOWN",
            "data": [],
            "mail_servers": [],
            "findings": [],
            "error": result.get("error")
        }

    records = result.get("records", [])

    # No MX record
    if not records:
        finding = create_finding(
            category="Email Infrastructure",
            title="No MX record detected",
            severity="HIGH",
            risk="The domain may not have a configured inbound email service.",
            description=(
                "No MX record was found for this domain."
            ),
            recommendation=(
                "If this domain is intended to receive email, "
                "configure the appropriate MX records."
            )
        )

        return {
            "status": "success",
            "posture": "MISSING",
            "data": [],
            "mail_servers": [],
            "findings": [finding]
        }

    # RFC-style null MX: 0 .
    null_mx = any(
        record.get("priority") == 0
        and record.get("mail_server", "") in ("", ".")
        for record in records
    )

    if null_mx:
        return {
            "status": "success",
            "posture": "NO_MAIL",
            "data": records,
            "mail_servers": [],
            "findings": []
        }

    mail_servers = [
        record["mail_server"]
        for record in records
        if record.get("mail_server")
    ]

    return {
        "status": "success",
        "posture": "CONFIGURED",
        "data": records,
        "mail_servers": mail_servers,
        "findings": []
    }


# ---------------------------------------------------------
# SPF Analysis
# ---------------------------------------------------------

def analyze_spf(domain):
    result = lookup_spf(domain)

    if result["status"] == "error":
        return {
            "status": "error",
            "posture": "UNKNOWN",
            "data": [],
            "policy": None,
            "findings": [],
            "error": result.get("error")
        }

    spf_records = result.get("records", [])

    # SPF missing
    if not spf_records:
        finding = create_finding(
            category="Email Authentication",
            title="SPF record is missing",
            severity="HIGH",
            risk=(
                "The domain does not publish an SPF policy "
                "to identify authorized email senders."
            ),
            description=(
                "No SPF record was detected."
            ),
            recommendation=(
                "Publish an SPF record that authorizes the "
                "legitimate email-sending services used by the organization."
            )
        )

        return {
            "status": "success",
            "posture": "MISSING",
            "data": [],
            "policy": None,
            "findings": [finding]
        }

    findings = []

    # Multiple SPF records
    if len(spf_records) > 1:
        findings.append(
            create_finding(
                category="Email Authentication",
                title="Multiple SPF records detected",
                severity="HIGH",
                risk=(
                    "Multiple SPF records can cause SPF evaluation "
                    "problems and may invalidate the intended policy."
                ),
                description=(
                    "More than one SPF record was found for the domain."
                ),
                recommendation=(
                    "Combine the authorized mechanisms into a single "
                    "valid SPF record."
                )
            )
        )

    spf = spf_records[0].lower()

    # Determine SPF policy
    if spf.endswith("-all"):
        policy = "-all"
        posture = "STRONG"

    elif spf.endswith("~all"):
        policy = "~all"
        posture = "WEAK"

        findings.append(
            create_finding(
                category="Email Authentication",
                title="SPF uses a SoftFail policy",
                severity="MEDIUM",
                risk=(
                    "Unauthorized senders may not be strongly rejected "
                    "by receiving systems."
                ),
                description=(
                    "The SPF record ends with ~all, which indicates "
                    "SoftFail for unauthorized senders."
                ),
                recommendation=(
                    "Review legitimate sending sources and consider "
                    "whether a stricter SPF policy is appropriate."
                )
            )
        )

    elif spf.endswith("?all"):
        policy = "?all"
        posture = "WEAK"

        findings.append(
            create_finding(
                category="Email Authentication",
                title="SPF uses a Neutral policy",
                severity="MEDIUM",
                risk=(
                    "The SPF policy provides little enforcement "
                    "against unauthorized senders."
                ),
                description=(
                    "The SPF record uses ?all."
                ),
                recommendation=(
                    "Review the SPF configuration and use an "
                    "appropriate authorization policy."
                )
            )
        )

    elif spf.endswith("+all"):
        policy = "+all"
        posture = "CRITICAL"

        findings.append(
            create_finding(
                category="Email Authentication",
                title="SPF allows all senders",
                severity="CRITICAL",
                risk=(
                    "The SPF record effectively authorizes any sender "
                    "to send email for the domain."
                ),
                description=(
                    "The SPF record uses +all."
                ),
                recommendation=(
                    "Remove +all and authorize only legitimate "
                    "email-sending services."
                )
            )
        )

    else:
        policy = "UNKNOWN"
        posture = "UNKNOWN"

        findings.append(
            create_finding(
                category="Email Authentication",
                title="SPF policy could not be determined",
                severity="MEDIUM",
                risk=(
                    "The SPF record does not contain a clearly "
                    "recognized all mechanism."
                ),
                description=(
                    "The SPF record was detected, but its final "
                    "authorization mechanism could not be classified."
                ),
                recommendation=(
                    "Review the SPF record and ensure that it ends "
                    "with an appropriate all mechanism."
                )
            )
        )

    return {
        "status": "success",
        "posture": posture,
        "data": spf_records,
        "policy": policy,
        "findings": findings
    }


# ---------------------------------------------------------
# DMARC Analysis
# ---------------------------------------------------------

def analyze_dmarc(domain, parent_domain_result=None):

    dmarc_domain = f"_dmarc.{domain}"

    if parent_domain_result is None:
        parent_domain_result = analyze_mx(domain)

    if parent_domain_result.get("status") != "success":
        return {
            "status": "error",
            "posture": "UNKNOWN",
            "data": [],
            "policy": None,
            "subdomain_policy": None,
            "findings": [],
            "error": parent_domain_result.get(
                "error",
                "The parent domain could not be verified."
            )
        }

    result = lookup_txt(
        dmarc_domain,
        parent_domain_exists=True
    )

    if result["status"] == "error":
        return {
            "status": "error",
            "posture": "UNKNOWN",
            "data": [],
            "policy": None,
            "subdomain_policy": None,
            "findings": [],
            "error": result.get("error")
        }

    txt_records = result.get("records", [])

    dmarc_records = [
        record
        for record in txt_records
        if record.lower().startswith("v=dmarc1")
    ]

    # DMARC missing
    if not dmarc_records:
        finding = create_finding(
            category="Email Authentication",
            title="DMARC record is missing",
            severity="HIGH",
            risk=(
                "The domain has reduced protection against "
                "email spoofing and impersonation."
            ),
            description=(
                "No DMARC record was detected at _dmarc."
            ),
            recommendation=(
                "Publish a DMARC record and begin with an appropriate "
                "monitoring policy before moving toward enforcement."
            )
        )

        return {
            "status": "success",
            "posture": "MISSING",
            "data": [],
            "policy": None,
            "subdomain_policy": None,
            "findings": [finding]
        }

    findings = []

    # Multiple DMARC records
    if len(dmarc_records) > 1:
        findings.append(
            create_finding(
                category="Email Authentication",
                title="Multiple DMARC records detected",
                severity="HIGH",
                risk=(
                    "Multiple DMARC records can create policy "
                    "evaluation problems."
                ),
                description=(
                    "More than one DMARC record was found."
                ),
                recommendation=(
                    "Consolidate the records into one valid DMARC policy."
                )
            )
        )

    dmarc = dmarc_records[0]

    # Parse DMARC tags
    tags = {}

    for part in dmarc.split(";"):
        part = part.strip()

        if "=" in part:
            key, value = part.split("=", 1)
            tags[key.lower().strip()] = value.strip()

    policy = tags.get("p")
    subdomain_policy = tags.get("sp")

    # Determine posture
    if policy == "reject":
        posture = "STRONG"

    elif policy == "quarantine":
        posture = "GOOD"

    elif policy == "none":
        posture = "WEAK"

        findings.append(
            create_finding(
                category="Email Authentication",
                title="DMARC is in monitoring mode",
                severity="MEDIUM",
                risk=(
                    "DMARC is not requesting quarantine or rejection "
                    "of messages that fail DMARC."
                ),
                description=(
                    "The DMARC policy is set to p=none."
                ),
                recommendation=(
                    "Monitor DMARC reports, verify legitimate sending "
                    "sources, and consider moving toward enforcement."
                )
            )
        )

    else:
        posture = "UNKNOWN"

        findings.append(
            create_finding(
                category="Email Authentication",
                title="DMARC policy is missing or invalid",
                severity="HIGH",
                risk=(
                    "The domain does not have a clearly defined "
                    "DMARC enforcement policy."
                ),
                description=(
                    "A DMARC record exists, but a valid p= policy "
                    "could not be identified."
                ),
                recommendation=(
                    "Review the DMARC record and define an appropriate "
                    "policy such as none, quarantine, or reject."
                )
            )
        )

    return {
        "status": "success",
        "posture": posture,
        "data": dmarc_records,
        "policy": policy,
        "subdomain_policy": subdomain_policy,
        "alignment": {
            "dkim": tags.get("adkim", "r"),
            "spf": tags.get("aspf", "r")
        },
        "findings": findings
    }


# ---------------------------------------------------------
# Overall Email Security Analysis
# ---------------------------------------------------------

def analyze_email_security(domain, dkim_selector=None):

    mx_result = analyze_mx(domain)
    spf_result = analyze_spf(domain)
    dmarc_result = analyze_dmarc(domain, mx_result)

    # DKIM selector is optional.
    # If provided, check that selector directly.
    # If not provided, perform automatic selector discovery.
    dkim_result = analyze_dkim(
        domain,
        dkim_selector
    )

    findings = (
        mx_result.get("findings", [])
        + spf_result.get("findings", [])
        + dmarc_result.get("findings", [])
        + dkim_result.get("findings", [])
    )

    return {
        "domain": domain,

        "posture": {
            "mx": mx_result.get("posture"),
            "spf": spf_result.get("posture"),
            "dkim": dkim_result.get("posture"),
            "dmarc": dmarc_result.get("posture")
        },

        "checks": {
            "mx": mx_result,
            "spf": spf_result,
            "dkim": dkim_result,
            "dmarc": dmarc_result
        },

        "findings": findings,

        "finding_count": len(findings)
    }
