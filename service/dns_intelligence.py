# ==========================================
# DNS INTELLIGENCE ENGINE
# ==========================================

import re
from services.dns_service import discover_dkim_selectors


# ==========================================
# MAIN INTELLIGENCE FUNCTION
# ==========================================

def analyze_dns(domain, records):
    """
    Analyze DNS records and generate
    useful infrastructure and security findings.

    Parameters:
        domain  - domain being analyzed
        records - dictionary containing DNS records

    Returns:
        dictionary containing intelligence findings
    """

    findings = []


    # ======================================
    # GET RECORDS SAFELY
    # ======================================

    a_records = records.get("A", [])
    aaaa_records = records.get("AAAA", [])
    mx_records = records.get("MX", [])
    txt_records = records.get("TXT", [])
    ns_records = records.get("NS", [])
    cname_records = records.get("CNAME", [])
    soa_records = records.get("SOA", [])
    srv_records = records.get("SRV", [])
    spf_records = records.get("SPF", [])
    dmarc_records = records.get("DMARC", [])

    # ======================================
    # EMAIL INFRASTRUCTURE
    # ======================================

    analyze_mx(
        mx_records,
        findings
    )


    # ======================================
    # SPF
    # ======================================

    analyze_spf(
        spf_records,
        findings
    )


    # ======================================
    # DMARC
    # ======================================

    analyze_dmarc(
        domain,
        records,
        findings
    )
    # ======================================
    # DKIM
    # ======================================

    analyze_dkim(
    domain,
    records,
    findings
)


    # ======================================
    # DNS PROVIDER
    # ======================================

    analyze_dns_provider(
        ns_records,
        findings
    )


    # ======================================
    # NAMESERVERS
    # ======================================

    analyze_nameservers(
        ns_records,
        findings
    )


    # ======================================
    # INFRASTRUCTURE
    # ======================================

    analyze_ip_addresses(
        a_records,
        aaaa_records,
        findings
    )


    # ======================================
    # CNAME / CDN
    # ======================================

    analyze_cname(
        cname_records,
        findings
    )


    # ======================================
    # SOA
    # ======================================

    analyze_soa(
        soa_records,
        findings
    )


    # ======================================
    # SRV
    # ======================================

    analyze_srv(
        srv_records,
        findings
    )


    # ======================================
    # TXT SECURITY SIGNALS
    # ======================================

    analyze_txt(
        txt_records,
        findings
    )


    # ======================================
    # DNS HEALTH
    # ======================================

    analyze_dns_health(
        records,
        findings
    )


    # ======================================
    # RETURN RESULT
    # ======================================

    return {
        "domain": domain,
        "findings": findings
    }


# ==========================================
# MX / EMAIL PROVIDER
# ==========================================

def analyze_mx(mx_records, findings):

    if not mx_records:

        findings.append({
            "category": "Email Infrastructure",
            "signal": "MX Records",
            "status": "warning",
            "value": "Not detected",
            "details": "No MX records were found. The domain may not be configured to receive email."
        })

        return


    provider = detect_mail_provider(
        mx_records
    )


    if provider:

        findings.append({
            "category": "Email Infrastructure",
            "signal": "Mail Provider",
            "status": "detected",
            "value": provider,
            "details": "Mail provider identified from MX records."
        })

    else:

        findings.append({
            "category": "Email Infrastructure",
            "signal": "Mail Provider",
            "status": "detected",
            "value": "Unknown",
            "details": "MX records are present, but the mail provider could not be identified."
        })


    findings.append({
        "category": "Email Infrastructure",
        "signal": "MX Records",
        "status": "present",
        "value": f"{len(mx_records)} record(s)",
        "details": "The domain has configured mail exchange records."
    })


# ==========================================
# MAIL PROVIDER DETECTION
# ==========================================

def detect_mail_provider(mx_records):

    text = " ".join(
        mx_records
    ).lower()


    if (
        "google.com" in text
        or "googlemail.com" in text
    ):
        return "Google"


    if (
        "outlook.com" in text
        or "microsoft.com" in text
        or "protection.outlook.com" in text
    ):
        return "Microsoft 365"


    if "protonmail" in text:
        return "Proton Mail"


    if "zoho" in text:
        return "Zoho"


    if "mimecast" in text:
        return "Mimecast"


    if "pphosted" in text:
        return "Proofpoint"


    if "yahoodns" in text:
        return "Yahoo"


    return None


# ==========================================
# SPF ANALYSIS
# ==========================================

def analyze_spf(spf_records, findings):

    if not spf_records:

        findings.append({
            "category": "Email Security",
            "signal": "SPF",
            "status": "warning",
            "value": "Missing",
            "details": "No SPF record was detected. SPF helps identify authorized email senders."
        })

        return


    # SPF present

    spf = spf_records[0].strip()


    findings.append({
        "category": "Email Security",
        "signal": "SPF",
        "status": "present",
        "value": "Detected",
        "details": spf
    })


    # --------------------------------------
    # SPF POLICY
    # --------------------------------------

    if re.search(
        r"\s-all$",
        spf,
        re.IGNORECASE
    ):

        findings.append({
            "category": "Email Security",
            "signal": "SPF Policy",
            "status": "good",
            "value": "Fail (-all)",
            "details": "The SPF policy uses -all, which requests strict rejection of unauthorized senders."
        })


    elif re.search(
        r"\s~all$",
        spf,
        re.IGNORECASE
    ):

        findings.append({
            "category": "Email Security",
            "signal": "SPF Policy",
            "status": "warning",
            "value": "SoftFail (~all)",
            "details": "The SPF policy uses ~all, which is less strict than -all."
        })


    elif re.search(
        r"\s\?all$",
        spf,
        re.IGNORECASE
    ):

        findings.append({
            "category": "Email Security",
            "signal": "SPF Policy",
            "status": "warning",
            "value": "Neutral (?all)",
            "details": "The SPF policy does not explicitly authorize or reject unmatched senders."
        })


    elif re.search(
        r"\s\+all$",
        spf,
        re.IGNORECASE
    ):

        findings.append({
            "category": "Email Security",
            "signal": "SPF Policy",
            "status": "critical",
            "value": "Pass (+all)",
            "details": "The SPF policy allows all senders, which significantly reduces SPF protection."
        })


    else:

        findings.append({
            "category": "Email Security",
            "signal": "SPF Policy",
            "status": "warning",
            "value": "Unclear",
            "details": "An SPF record was found but its final all mechanism could not be determined."
        })


    # --------------------------------------
    # SPF INCLUDE COUNT
    # --------------------------------------

    include_count = len(
        re.findall(
            r"\binclude:",
            spf,
            re.IGNORECASE
        )
    )


    if include_count > 0:

        findings.append({
            "category": "Email Security",
            "signal": "SPF Includes",
            "status": "detected",
            "value": str(include_count),
            "details": f"The SPF record contains {include_count} include mechanism(s)."
        })


# ==========================================
# DMARC ANALYSIS
# ==========================================

def analyze_dmarc(domain, records, findings):

    # DMARC is looked up separately at:
    # _dmarc.example.com

    dmarc_records = records.get(
        "DMARC",
        []
    )

    # --------------------------------------
    # CHECK DMARC RECORD
    # --------------------------------------

    if not dmarc_records:

        findings.append({
            "category": "Email Security",
            "signal": "DMARC",
            "status": "warning",
            "value": "Missing",
            "details": "No DMARC record was detected at _dmarc."
        })

        return


    # --------------------------------------
    # CLEAN DMARC RECORD
    # --------------------------------------

    dmarc = str(
        dmarc_records[0]
    ).replace(
        '"',
        ''
    ).strip()


    # --------------------------------------
    # DMARC RECORD PRESENT
    # --------------------------------------

    findings.append({
        "category": "Email Security",
        "signal": "DMARC",
        "status": "present",
        "value": "Detected",
        "details": dmarc
    })


    # --------------------------------------
    # DMARC POLICY
    # --------------------------------------

    policy_match = re.search(
        r"(?:^|;)\s*p=([^;]+)",
        dmarc,
        re.IGNORECASE
    )


    if policy_match:

        policy = (
            policy_match
            .group(1)
            .strip()
            .lower()
        )


        if policy == "reject":

            status = "good"

            details = (
                "DMARC is configured with "
                "p=reject, which requests "
                "receiving mail systems to "
                "reject messages that fail "
                "DMARC."
            )


        elif policy == "quarantine":

            status = "warning"

            details = (
                "DMARC is configured with "
                "p=quarantine, which requests "
                "receiving mail systems to "
                "treat failing messages as "
                "suspicious."
            )


        elif policy == "none":

            status = "warning"

            details = (
                "DMARC is configured with "
                "p=none, which primarily "
                "provides monitoring rather "
                "than enforcement."
            )


        else:

            status = "warning"

            details = (
                "A DMARC policy was found, "
                "but the policy value is "
                "not recognized."
            )


        findings.append({
            "category": "Email Security",
            "signal": "DMARC Policy",
            "status": status,
            "value": policy,
            "details": details
        })


    # --------------------------------------
    # AGGREGATE REPORTING
    # --------------------------------------

    rua_match = re.search(
        r"(?:^|;)\s*rua=([^;]+)",
        dmarc,
        re.IGNORECASE
    )


    if rua_match:

        rua = (
            rua_match
            .group(1)
            .strip()
        )

        findings.append({
            "category": "Email Security",
            "signal": "DMARC Reports",
            "status": "detected",
            "value": "Aggregate reporting enabled",
            "details": f"DMARC aggregate reports are sent to: {rua}"
        })

    else:

        findings.append({
            "category": "Email Security",
            "signal": "DMARC Reports",
            "status": "info",
            "value": "Not configured",
            "details": "No rua reporting address was found in the DMARC record."
        })

# ==========================================
# DKIM ANALYSIS
# ==========================================

def analyze_dkim(domain, records, findings):

   
