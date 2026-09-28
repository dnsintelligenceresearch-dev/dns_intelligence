"""
DKIM Discovery, Validation, and Security Analysis

Goals:
- Discover DKIM selectors using common selector names
- Support direct TXT DKIM records
- Support CNAME-based DKIM records
- Follow CNAME targets to provider DKIM TXT records
- Distinguish:
    * valid DKIM key
    * revoked DKIM key (p=)
    * missing public key
    * unresolved CNAME
    * invalid public key
- Detect RSA key type and key length
- Avoid treating unused/unresolved selectors as active DKIM failures
- Keep selector-level details
- Determine overall DKIM posture from usable/verified DKIM evidence
"""

import base64
import binascii

import dns.resolver
from cryptography.hazmat.primitives.serialization import load_der_public_key
from cryptography.hazmat.primitives.asymmetric import rsa


# ---------------------------------------------------------
# Common DKIM Selectors
# ---------------------------------------------------------

DKIM_SELECTORS = [
    # Google Workspace
    "google",

    # Microsoft 365
    "selector1",
    "selector2",

    # Common / generic
    "default",
    "dkim",
    "mail",
    "s1",
    "s2",
    "k1",
    "k2",
    "k3",

    # Hostinger
    "hostingermail-a",
    "hostingermail-b",
    "hostingermail-c",

    # Brevo
    "brevo1",
    "brevo2",

    # Mailchimp / Mandrill
    "mte1",
    "mte2",

    # Mailgun / transactional mail
    "pdk1",
    "pdk2",

    # Zoho / common provider selectors
    "zoho",
    "zmail",

    # Other commonly encountered selectors
    "smtp",
    "pm",
    "sig1",
    "zendesk1",
    "zendesk2",
]


# ---------------------------------------------------------
# Helper: Create Finding
# ---------------------------------------------------------

def create_dkim_finding(
    title,
    severity,
    risk,
    description,
    recommendation
):
    return {
        "category": "Email Authentication",
        "title": title,
        "severity": severity,
        "risk": risk,
        "description": description,
        "recommendation": recommendation,
    }


# ---------------------------------------------------------
# Helper: Avoid Duplicate Findings
# ---------------------------------------------------------

def append_unique_findings(target, findings):

    finding_fields = (
        "category",
        "title",
        "severity",
        "risk",
        "description",
        "recommendation",
    )

    existing = {
        tuple(finding.get(field) for field in finding_fields)
        for finding in target
    }

    for finding in findings:

        key = tuple(
            finding.get(field)
            for field in finding_fields
        )

        if key not in existing:
            target.append(finding)
            existing.add(key)


# ---------------------------------------------------------
# DNS: CNAME Lookup
# ---------------------------------------------------------

def resolve_cname(hostname):
    """
    Resolve a CNAME record.

    Returns:

        {
            "target": "provider.example.com"
        }

    or None.
    """

    try:

        answers = dns.resolver.resolve(
            hostname,
            "CNAME",
            lifetime=5,
        )

        for answer in answers:

            return {
                "target": str(answer.target).rstrip(".")
            }

        return None

    except (
        dns.resolver.NXDOMAIN,
        dns.resolver.NoAnswer,
        dns.resolver.NoNameservers,
        dns.exception.Timeout,
    ):
        return None

    except Exception:
        return None


# ---------------------------------------------------------
# DNS: TXT Lookup
# ---------------------------------------------------------

def lookup_txt_record(hostname):
    """
    Resolve TXT records.

    Returns:
        list[str]
    """

    try:

        answers = dns.resolver.resolve(
            hostname,
            "TXT",
            lifetime=5,
        )

        records = []

        for answer in answers:

            try:

                text = b"".join(
                    answer.strings
                ).decode(
                    "utf-8",
                    errors="ignore",
                )

            except Exception:

                text = str(answer)

            records.append(text)

        return records

    except (
        dns.resolver.NXDOMAIN,
        dns.resolver.NoAnswer,
        dns.resolver.NoNameservers,
        dns.exception.Timeout,
    ):
        return []

    except Exception:
        return []


# ---------------------------------------------------------
# Determine Whether TXT Is DKIM
# ---------------------------------------------------------

def is_dkim_record(record):
    """
    Determine whether a TXT record looks like a DKIM record.

    A DKIM record normally contains:
        v=DKIM1
    and/or:
        p=

    We intentionally avoid treating arbitrary TXT records
    as DKIM records.
    """

    if not record:
        return False

    normalized = record.strip().lower()

    if "v=dkim1" in normalized:
        return True

    if "p=" in normalized and (
        "k=" in normalized
        or "t=" in normalized
    ):
        return True

    return False


# ---------------------------------------------------------
# DKIM DNS Lookup
# ---------------------------------------------------------

def lookup_dkim_record(domain, selector):
    """
    Look up a DKIM record.

    Supports:

    1. Direct TXT

        selector._domainkey.example.com
            -> TXT

    2. CNAME-based DKIM

        selector._domainkey.example.com
            -> CNAME
            -> provider.example.com
            -> TXT

    Returns a dictionary describing what was found.

    Important:

    A CNAME without a usable target TXT record is NOT
    treated as a revoked DKIM key.

    Example:

        {
            "status": "found",
            "record": "...",
            "record_type": "TXT",
            "cname_target": None
        }

    CNAME with usable target:

        {
            "status": "found",
            "record": "...",
            "record_type": "CNAME",
            "cname_target": "provider.example.com"
        }

    CNAME exists but target has no DKIM TXT:

        {
            "status": "unresolved",
            "record": None,
            "record_type": "CNAME",
            "cname_target": "provider.example.com"
        }

    No record:

        {
            "status": "not_found"
        }
    """

    hostname = f"{selector}._domainkey.{domain}"

    # -----------------------------------------------------
    # 1. Direct TXT
    # -----------------------------------------------------

    txt_records = lookup_txt_record(hostname)

    dkim_txt_records = [
        record
        for record in txt_records
        if is_dkim_record(record)
    ]

    if dkim_txt_records:

        return {
            "status": "found",
            "record": dkim_txt_records[0],
            "record_type": "TXT",
            "cname_target": None,
        }

    # -----------------------------------------------------
    # 2. CNAME
    # -----------------------------------------------------

    cname = resolve_cname(hostname)

    if not cname:

        return {
            "status": "not_found",
            "record": None,
            "record_type": None,
            "cname_target": None,
        }

    cname_target = cname.get("target")

    if not cname_target:

        return {
            "status": "unresolved",
            "record": None,
            "record_type": "CNAME",
            "cname_target": None,
        }

    # -----------------------------------------------------
    # 3. Follow CNAME
    # -----------------------------------------------------

    target_txt_records = lookup_txt_record(
        cname_target
    )

    target_dkim_records = [
        record
        for record in target_txt_records
        if is_dkim_record(record)
    ]

    if not target_dkim_records:

        return {
            "status": "unresolved",
            "record": None,
            "record_type": "CNAME",
            "cname_target": cname_target,
        }

    return {
        "status": "found",
        "record": target_dkim_records[0],
        "record_type": "CNAME",
        "cname_target": cname_target,
    }


# ---------------------------------------------------------
# Parse DKIM Record
# ---------------------------------------------------------

def parse_dkim_record(record):

    tags = {}

    if not record:
        return tags

    for item in record.split(";"):

        item = item.strip()

        if not item:
            continue

        if "=" not in item:
            continue

        key, value = item.split("=", 1)

        key = key.strip().lower()
        value = value.strip()

        tags[key] = value

    return tags


# ---------------------------------------------------------
# RSA Key Length
# ---------------------------------------------------------

def get_rsa_key_length(public_key):

    if not public_key:
        return None

    try:

        cleaned_key = "".join(
            public_key.split()
        )

        key_data = base64.b64decode(
            cleaned_key,
            validate=True,
        )

        key = load_der_public_key(
            key_data
        )

        if isinstance(
            key,
            rsa.RSAPublicKey
        ):
            return key.key_size

        return None

    except (
        ValueError,
        TypeError,
        binascii.Error,
    ):
        return None

    except Exception:
        return None


# ---------------------------------------------------------
# Validate DKIM Record
# ---------------------------------------------------------

def validate_dkim_record(record):
    """
    Validate a DKIM TXT record.

    Important distinction:

        p=
            -> revoked

        missing p=
            -> invalid/missing

        valid p=
            -> validate public key

    Returns:

        valid
        version
        key_type
        public_key_present
        key_length
        state
        reason
    """

    tags = parse_dkim_record(record)

    version = tags.get("v")
    key_type = tags.get("k", "rsa").lower()
    public_key = tags.get("p")

    result = {
        "valid": False,
        "version": version,
        "key_type": (
            key_type.upper()
            if key_type
            else None
        ),
        "public_key_present": bool(public_key),
        "key_length": None,
        "state": "INVALID",
        "reason": None,
    }

    # -----------------------------------------------------
    # Version
    # -----------------------------------------------------

    if version and version.upper() != "DKIM1":

        result["state"] = "INVALID"

        result["reason"] = (
            "Invalid DKIM version."
        )

        return result

    # -----------------------------------------------------
    # No p= tag
    # -----------------------------------------------------

    if public_key is None:

        result["state"] = "MISSING_KEY"

        result["reason"] = (
            "DKIM public key is missing."
        )

        return result

    # -----------------------------------------------------
    # Empty p= means revoked
    # -----------------------------------------------------

    if public_key.strip() == "":

        result["state"] = "REVOKED"

        result["reason"] = (
            "DKIM public key is revoked."
        )

        return result

    # -----------------------------------------------------
    # RSA
    # -----------------------------------------------------

    if key_type == "rsa":

        key_length = get_rsa_key_length(
            public_key
        )

        result["key_length"] = key_length

        if key_length is None:

            result["state"] = "INVALID"

            result["reason"] = (
                "Unable to parse the RSA public key."
            )

            return result

        result["valid"] = True
        result["state"] = "VALID"

        return result

    # -----------------------------------------------------
    # Unsupported key type
    # -----------------------------------------------------

    result["state"] = "UNSUPPORTED"

    result["reason"] = (
        f"Unsupported DKIM key type: {key_type}."
    )

    return result


# ---------------------------------------------------------
# DKIM Security Analysis
# ---------------------------------------------------------

def analyze_dkim_security(
    validation,
    selector=None
):

    findings = []

    selector_name = (
        selector
        or "the discovered selector"
    )

    state = validation.get(
        "state",
        "INVALID"
    )

    # =====================================================
    # REVOKED
    # =====================================================

    if state == "REVOKED":

        finding = create_dkim_finding(
            title="DKIM public key is revoked",
            severity="HIGH",
            risk=(
                f"The DKIM selector '{selector_name}' "
                "contains an empty p= value, which indicates "
                "that its public key has been revoked."
            ),
            description=(
                "The DKIM record explicitly publishes an empty "
                "public-key value."
            ),
            recommendation=(
                f"Remove the revoked DKIM selector '{selector_name}' "
                "if it is no longer used, or publish a valid DKIM "
                "public key if the selector is still active."
            ),
        )

        findings.append(finding)

        return {
            "posture": "WEAK",
            "risk": "HIGH",
            "state": "REVOKED",
            "findings": findings,
        }

    # =====================================================
    # MISSING PUBLIC KEY
    # =====================================================

    if state == "MISSING_KEY":

        finding = create_dkim_finding(
            title="DKIM record is missing a public key",
            severity="MEDIUM",
            risk=(
                f"The selector '{selector_name}' has a DKIM "
                "record but does not publish a public key."
            ),
            description=(
                "The DKIM record exists, but its p= tag is missing."
            ),
            recommendation=(
                f"Verify whether '{selector_name}' is an active "
                "DKIM selector. If it is active, publish a valid "
                "DKIM public key."
            ),
        )

        findings.append(finding)

        return {
            "posture": "UNKNOWN",
            "risk": "MEDIUM",
            "state": "MISSING_KEY",
            "findings": findings,
        }

    # =====================================================
    # INVALID
    # =====================================================

    if state == "INVALID":

        finding = create_dkim_finding(
            title="DKIM record is invalid",
            severity="HIGH",
            risk=(
                validation.get("reason")
                or (
                    f"The DKIM selector '{selector_name}' "
                    "contains an invalid record."
                )
            ),
            description=(
                "The discovered DKIM record could not be "
                "successfully validated."
            ),
            recommendation=(
                f"Review the DKIM record for '{selector_name}' "
                "and ensure that it publishes a valid public key."
            ),
        )

        findings.append(finding)

        return {
            "posture": "UNKNOWN",
            "risk": "HIGH",
            "state": "INVALID",
            "findings": findings,
        }

    # =====================================================
    # UNSUPPORTED KEY TYPE
    # =====================================================

    if state == "UNSUPPORTED":

        finding = create_dkim_finding(
            title="DKIM uses an unsupported key type",
            severity="MEDIUM",
            risk=(
                validation.get("reason")
                or (
                    f"The DKIM selector '{selector_name}' "
                    "uses an unsupported key type."
                )
            ),
            description=(
                "The analyzer cannot perform detailed "
                "cryptographic validation for this key type."
            ),
            recommendation=(
                "Verify the DKIM configuration and use a "
                "supported key type."
            ),
        )

        findings.append(finding)

        return {
            "posture": "UNKNOWN",
            "risk": "MEDIUM",
            "state": "UNSUPPORTED",
            "findings": findings,
        }

    # =====================================================
    # VALID KEY
    # =====================================================

    key_type = validation.get("key_type")
    key_length = validation.get("key_length")

    if key_type == "RSA":

        # -------------------------------------------------
        # 2048+
        # -------------------------------------------------

        if key_length and key_length >= 2048:

            return {
                "posture": "STRONG",
                "risk": "LOW",
                "state": "VALID",
                "findings": [],
            }

        # -------------------------------------------------
        # 1024
        # -------------------------------------------------

        if key_length == 1024:

            finding = create_dkim_finding(
                title="DKIM uses a 1024-bit RSA key",
                severity="MEDIUM",
                risk=(
                    f"The discovered DKIM selector "
                    f"'{selector_name}' uses a valid "
                    "1024-bit RSA public key."
                ),
                description=(
                    "The DKIM key is valid but uses a 1024-bit "
                    "RSA key, which is below the recommended "
                    "2048-bit key size."
                ),
                recommendation=(
                    f"If '{selector_name}' is actively used "
                    "for email signing, consider rotating "
                    "the DKIM key to 2048-bit RSA."
                ),
            )

            findings.append(finding)

            return {
                "posture": "WEAK",
                "risk": "MEDIUM",
                "state": "VALID",
                "findings": findings,
            }

        # -------------------------------------------------
        # Below 1024
        # -------------------------------------------------

        if key_length and key_length < 1024:

            finding = create_dkim_finding(
                title="DKIM uses a weak RSA key",
                severity="HIGH",
                risk=(
                    f"The discovered DKIM selector "
                    f"'{selector_name}' uses an RSA public key "
                    "smaller than 1024 bits."
                ),
                description=(
                    "The DKIM key size is below the "
                    "recommended security level."
                ),
                recommendation=(
                    f"Replace the DKIM key used by "
                    f"'{selector_name}' with a stronger "
                    "2048-bit or larger RSA key."
                ),
            )

            findings.append(finding)

            return {
                "posture": "WEAK",
                "risk": "HIGH",
                "state": "VALID",
                "findings": findings,
            }

    # -----------------------------------------------------
    # Fallback
    # -----------------------------------------------------

    return {
        "posture": "UNKNOWN",
        "risk": "UNKNOWN",
        "state": "UNKNOWN",
        "findings": [],
    }


# ---------------------------------------------------------
# Build Selector Result
# ---------------------------------------------------------

def build_selector_result(
    selector,
    dns_result,
    validation=None,
    security=None
):

    validation = validation or {}
    security = security or {}

    return {
        "selector": selector,

        "record": dns_result.get(
            "record"
        ),

        "record_type": dns_result.get(
            "record_type"
        ),

        "cname_target": dns_result.get(
            "cname_target"
        ),

        "dns_status": dns_result.get(
            "status"
        ),

        "version": validation.get(
            "version"
        ),

        "key_type": validation.get(
            "key_type"
        ),

        "public_key_present": validation.get(
            "public_key_present"
        ),

        "key_length": validation.get(
            "key_length"
        ),

        "valid": validation.get(
            "valid"
        ),

        "state": validation.get(
            "state"
        ),

        "posture": security.get(
            "posture"
        ),

        "risk": security.get(
            "risk"
        ),

        "reason": validation.get(
            "reason"
        ),
    }


# ---------------------------------------------------------
# Overall DKIM Result
# ---------------------------------------------------------

def determine_overall_result(selectors):
    """
    Determine overall DKIM posture.

    Important:

    A discovered but unresolved/unused selector should NOT
    automatically downgrade the domain.

    Priority for usable DKIM keys:

        STRONG
        WEAK
        UNKNOWN

    Risk considers only verified/usable DKIM keys.

    Unresolved selectors are retained in selector-level
    results but do not automatically make the entire domain
    HIGH risk.
    """

    if not selectors:

        return "UNKNOWN", "UNKNOWN"

    valid_selectors = [
        item
        for item in selectors
        if item.get("state") == "VALID"
        and item.get("valid") is True
    ]

    # -----------------------------------------------------
    # No verified DKIM key
    # -----------------------------------------------------

    if not valid_selectors:

        # If we discovered selectors but none could be
        # cryptographically verified, we cannot conclude
        # that DKIM is securely configured.
        return "UNKNOWN", "UNKNOWN"

    postures = [
        item.get("posture")
        for item in valid_selectors
    ]

    risks = [
        item.get("risk")
        for item in valid_selectors
    ]

    # -----------------------------------------------------
    # Overall posture
    # -----------------------------------------------------

    if "STRONG" in postures:

        overall_posture = "STRONG"

    elif "WEAK" in postures:

        overall_posture = "WEAK"

    else:

        overall_posture = "UNKNOWN"

    # -----------------------------------------------------
    # Overall risk
    # -----------------------------------------------------

    if "HIGH" in risks:

        overall_risk = "HIGH"

    elif "MEDIUM" in risks:

        overall_risk = "MEDIUM"

    elif "LOW" in risks:

        overall_risk = "LOW"

    else:

        overall_risk = "UNKNOWN"

    return overall_posture, overall_risk


# ---------------------------------------------------------
# Main DKIM Analysis
# ---------------------------------------------------------

def analyze_dkim(
    domain,
    selector=None
):

    domain = (
        domain
        .strip()
        .lower()
        .rstrip(".")
    )

    # Clean manually supplied selector
    if selector:

        selector = (
            selector
            .strip()
            .lower()
            .rstrip(".")
        )

    selectors = []
    all_findings = []

    # =====================================================
    # MODE 1: USER-PROVIDED SELECTOR
    # =====================================================

    if selector:

        dns_result = lookup_dkim_record(
            domain,
            selector
        )

        # -------------------------------------------------
        # Selector not found
        # -------------------------------------------------

        if dns_result.get("status") == "not_found":

            finding = create_dkim_finding(
                title=(
                    "DKIM record not found for "
                    "the provided selector"
                ),
                severity="INFO",
                risk=(
                    f"No DKIM TXT or CNAME record was found "
                    f"at {selector}._domainkey.{domain}."
                ),
                description=(
                    "The provided selector could not be "
                    "resolved to a DKIM record."
                ),
                recommendation=(
                    "Verify the selector name and confirm "
                    "that the email provider has published "
                    "the corresponding DKIM record."
                ),
            )

            all_findings.append(finding)

            return {
                "status": "success",
                "posture": "UNKNOWN",
                "selectors": [],
                "findings": all_findings,
                "risk": "UNKNOWN",
            }

        # -------------------------------------------------
        # CNAME unresolved
        # -------------------------------------------------

        if dns_result.get("status") == "unresolved":

            selector_result = build_selector_result(
                selector,
                dns_result,
                validation={
                    "valid": False,
                    "version": None,
                    "key_type": "RSA",
                    "public_key_present": False,
                    "key_length": None,
                    "state": "UNRESOLVED",
                    "reason": (
                        "The DKIM CNAME exists, but its "
                        "target does not currently expose "
                        "a usable DKIM public key."
                    ),
                },
                security={
                    "posture": "UNKNOWN",
                    "risk": "UNKNOWN",
                },
            )

            selectors.append(
                selector_result
            )

            return {
                "status": "success",
                "posture": "UNKNOWN",
                "selectors": selectors,
                "findings": [],
                "risk": "UNKNOWN",
            }

        # -------------------------------------------------
        # Validate found record
        # -------------------------------------------------

        validation = validate_dkim_record(
            dns_result.get("record")
        )

        security = analyze_dkim_security(
            validation,
            selector
        )

        selector_result = build_selector_result(
            selector,
            dns_result,
            validation,
            security
        )

        selectors.append(
            selector_result
        )

        append_unique_findings(
            all_findings,
            security.get(
                "findings",
                []
            )
        )

        overall_posture, overall_risk = (
            determine_overall_result(
                selectors
            )
        )

        return {
            "status": "success",
            "posture": overall_posture,
            "selectors": selectors,
            "findings": all_findings,
            "risk": overall_risk,
        }

    # =====================================================
    # MODE 2: AUTOMATIC DISCOVERY
    # =====================================================

    for candidate in DKIM_SELECTORS:

        dns_result = lookup_dkim_record(
            domain,
            candidate
        )

        # -------------------------------------------------
        # Nothing found
        # -------------------------------------------------

        if dns_result.get("status") == "not_found":

            continue

        # -------------------------------------------------
        # CNAME exists but target has no usable key
        # -------------------------------------------------

        if dns_result.get("status") == "unresolved":

            selector_result = build_selector_result(
                candidate,
                dns_result,
                validation={
                    "valid": False,
                    "version": None,
                    "key_type": "RSA",
                    "public_key_present": False,
                    "key_length": None,
                    "state": "UNRESOLVED",
                    "reason": (
                        "The DKIM CNAME exists, but its "
                        "target does not currently expose "
                        "a usable DKIM public key."
                    ),
                },
                security={
                    "posture": "UNKNOWN",
                    "risk": "UNKNOWN",
                },
            )

            selectors.append(
                selector_result
            )

            # IMPORTANT:
            #
            # Do not create a HIGH-risk finding here.
            #
            # This selector may be unused, old, or provider
            # infrastructure that is not currently signing
            # mail.

            continue

        # -------------------------------------------------
        # Validate discovered DKIM record
        # -------------------------------------------------

        validation = validate_dkim_record(
            dns_result.get("record")
        )

        security = analyze_dkim_security(
            validation,
            candidate
        )

        selector_result = build_selector_result(
            candidate,
            dns_result,
            validation,
            security
        )

        selectors.append(
            selector_result
        )

        append_unique_findings(
            all_findings,
            security.get(
                "findings",
                []
            )
        )

    # =====================================================
    # AUTOMATIC DISCOVERY FAILED
    # =====================================================

    if not selectors:

        finding = create_dkim_finding(
            title=(
                "DKIM selector could not be "
                "automatically discovered"
            ),
            severity="INFO",
            risk=(
                "No DKIM record was found using the "
                "current automatic selector discovery list."
            ),
            description=(
                "The analyzer could not discover a DKIM "
                "selector automatically. This does not "
                "necessarily mean that DKIM is not configured."
            ),
            recommendation=(
                "Enter the DKIM selector used by the "
                "email provider and run the DKIM check again."
            ),
        )

        all_findings.append(
            finding
        )

        return {
            "status": "success",
            "posture": "UNKNOWN",
            "selectors": [],
            "findings": all_findings,
            "risk": "UNKNOWN",
        }

    # =====================================================
    # DETERMINE OVERALL RESULT
    # =====================================================

    overall_posture, overall_risk = (
        determine_overall_result(
            selectors
        )
    )

    return {
        "status": "success",
        "posture": overall_posture,
        "selectors": selectors,
        "findings": all_findings,
        "risk": overall_risk,
    }

