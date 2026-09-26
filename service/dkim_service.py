"""
DKIM Discovery, Validation, and Security Analysis

Phase 1:
- Discover DKIM records using common selectors
- Support DKIM TXT records
- Support CNAME-based DKIM records
- Follow CNAME to the DKIM public key
- Validate DKIM TXT records
- Detect public key
- Detect key type
- Determine RSA key length
- Produce posture, risk, and findings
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

    # Brevo / Sendinblue
    "brevo1",
    "brevo2",

    # Mailchimp / Mandrill
    "mte1",
    "mte2",

    # Mailgun / common transactional mail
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
# Helper: Create a Security Finding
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
        "recommendation": recommendation
    }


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
# DNS Helper
# ---------------------------------------------------------

def resolve_cname(hostname):
    """
    Resolve a CNAME record for a DKIM hostname.

    Returns:
        {
            "target": "example.dkim.provider.com.",
        }

    or None if no CNAME exists.
    """

    try:
        answers = dns.resolver.resolve(
            hostname,
            "CNAME",
            lifetime=5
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
# TXT Lookup Helper
# ---------------------------------------------------------

def lookup_txt_record(hostname):
    """
    Resolve TXT records for a hostname.

    Returns:
        list[str]
    """

    try:
        answers = dns.resolver.resolve(
            hostname,
            "TXT",
            lifetime=5
        )

        records = []

        for answer in answers:

            # TXT records may contain multiple strings.
            text = b"".join(answer.strings).decode(
                "utf-8",
                errors="ignore"
            )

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
# DKIM DNS Lookup
# ---------------------------------------------------------

def lookup_dkim_record(domain, selector):
    """
    Look up a DKIM record.

    Supports:

    1. Direct TXT DKIM records

        selector._domainkey.example.com
            -> TXT
            -> v=DKIM1; k=rsa; p=...

    2. CNAME-based DKIM records

        selector._domainkey.example.com
            -> CNAME
            -> provider.example.com
            -> TXT
            -> v=DKIM1; k=rsa; p=...

    Returns a list of dictionaries.

    Example:

        [
            {
                "record": "v=DKIM1; k=rsa; p=...",
                "record_type": "TXT",
                "cname_target": None
            }
        ]

    Or:

        [
            {
                "record": "v=DKIM1; k=rsa; p=...",
                "record_type": "CNAME",
                "cname_target": "provider.example.com"
            }
        ]
    """

    hostname = f"{selector}._domainkey.{domain}"

    results = []

    # -----------------------------------------------------
    # 1. Try direct TXT lookup
    # -----------------------------------------------------

    txt_records = lookup_txt_record(hostname)

    if txt_records:
        for record in txt_records:

            # Only treat records containing DKIM information
            # as DKIM records.
            if "v=DKIM1" in record.upper() or "p=" in record.lower():
                results.append({
                    "record": record,
                    "record_type": "TXT",
                    "cname_target": None
                })

        if results:
            return results

    # -----------------------------------------------------
    # 2. Check for CNAME
    # -----------------------------------------------------

    cname = resolve_cname(hostname)

    if not cname:
        return []

    cname_target = cname.get("target")

    if not cname_target:
        return []

    # -----------------------------------------------------
    # 3. Follow CNAME and resolve TXT
    # -----------------------------------------------------

    target_txt_records = lookup_txt_record(cname_target)

    for record in target_txt_records:

        if "v=DKIM1" in record.upper() or "p=" in record.lower():
            results.append({
                "record": record,
                "record_type": "CNAME",
                "cname_target": cname_target
            })

    return results


# ---------------------------------------------------------
# Parse DKIM Record
# ---------------------------------------------------------

def parse_dkim_record(record):
    """
    Convert a DKIM TXT record into a dictionary.

    Example:

        v=DKIM1; k=rsa; p=MIIBIjAN...

    becomes:

        {
            "v": "DKIM1",
            "k": "rsa",
            "p": "MIIBIjAN..."
        }
    """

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
    """
    Decode the DKIM RSA public key and determine
    the RSA key length.

    Returns:

        2048
        1024
        etc.

    Returns None if the key cannot be parsed.
    """

    if not public_key:
        return None

    try:

        # DKIM public keys are base64 encoded.
        # Remove whitespace in case the key is split
        # across multiple TXT strings.
        cleaned_key = "".join(public_key.split())

        key_data = base64.b64decode(
            cleaned_key,
            validate=True
        )

        key = load_der_public_key(key_data)

        if isinstance(key, rsa.RSAPublicKey):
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

    Returns a dictionary containing:

        valid
        version
        key_type
        public_key_present
        key_length
        reason
    """

    tags = parse_dkim_record(record)

    version = tags.get("v")
    key_type = tags.get("k", "rsa").lower()
    public_key = tags.get("p")

    result = {
        "valid": False,
        "version": version,
        "key_type": key_type.upper() if key_type else None,
        "public_key_present": bool(public_key),
        "key_length": None,
        "reason": None,
    }

    # -----------------------------------------------------
    # Validate DKIM version
    # -----------------------------------------------------

    if version and version.upper() != "DKIM1":

        result["reason"] = "Invalid DKIM version."

        return result

    # -----------------------------------------------------
    # Empty public key = revoked key
    # -----------------------------------------------------

    if public_key == "":

        result["reason"] = "DKIM public key is revoked."

        return result

    # -----------------------------------------------------
    # Missing public key
    # -----------------------------------------------------

    if not public_key:

        result["reason"] = "DKIM public key is missing."

        return result

    # -----------------------------------------------------
    # RSA Key
    # -----------------------------------------------------

    if key_type == "rsa":

        key_length = get_rsa_key_length(public_key)

        result["key_length"] = key_length

        if key_length is None:

            result["reason"] = (
                "Unable to parse the RSA public key."
            )

            return result

    # -----------------------------------------------------
    # Valid
    # -----------------------------------------------------

    result["valid"] = True

    return result


# ---------------------------------------------------------
# DKIM Security Analysis
# ---------------------------------------------------------

def analyze_dkim_security(validation, selector=None):

    findings = []

    if not validation.get("valid"):

        finding = create_dkim_finding(
            title="DKIM record is invalid or unusable",
            severity="HIGH",
            risk=(
                validation.get("reason")
                or "The DKIM record could not be validated."
            ),
            description=(
                "A DKIM selector was discovered, but the "
                "associated public key could not be validated."
            ),
            recommendation=(
                "Review the DKIM DNS record and ensure that "
                "a valid public key is published."
            )
        )

        findings.append(finding)

        return {
            "posture": "WEAK",
            "risk": "HIGH",
            "findings": findings
        }

    key_type = validation.get("key_type")
    key_length = validation.get("key_length")

    # -----------------------------------------------------
    # RSA
    # -----------------------------------------------------

    if key_type == "RSA":

        # 2048-bit or stronger
        if key_length and key_length >= 2048:

            return {
                "posture": "STRONG",
                "risk": "LOW",
                "findings": []
            }

        # -------------------------------------------------
        # 1024-bit
        # -------------------------------------------------

        if key_length == 1024:

            selector_name = selector or "the discovered selector"

            finding = create_dkim_finding(
                title="DKIM uses a 1024-bit RSA key",
                severity="MEDIUM",
                risk=(
                    f"The discovered DKIM selector "
                    f"'{selector_name}' uses a valid "
                    "1024-bit RSA public key."
                ),
                description=(
                    "This selector's DKIM key is valid but uses "
                    "a 1024-bit RSA key, which is below the "
                    "recommended 2048-bit key size."
                ),
                recommendation=(
                    f"If the '{selector_name}' selector is actively "
                    "used for email signing, consider rotating the "
                    "DKIM key to a 2048-bit RSA key."
                )
            )

            findings.append(finding)

            return {
                "posture": "WEAK",
                "risk": "MEDIUM",
                "findings": findings
            }

        # -------------------------------------------------
        # Below 1024
        # -------------------------------------------------

        if key_length and key_length < 1024:

            selector_name = selector or "the discovered selector"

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
                    f"Replace the DKIM key used by the "
                    f"'{selector_name}' selector with a "
                    "stronger 2048-bit or larger RSA key."
                )
            )

            findings.append(finding)

            return {
                "posture": "WEAK",
                "risk": "HIGH",
                "findings": findings
            }

    # -----------------------------------------------------
    # Unknown key type
    # -----------------------------------------------------

    finding = create_dkim_finding(
        title="DKIM uses an unrecognized key type",
        severity="MEDIUM",
        risk=(
            f"The DKIM record uses the key type "
            f"{key_type}."
        ),
        description=(
            "The current analyzer does not perform detailed "
            "validation for this key type."
        ),
        recommendation=(
            "Review the DKIM configuration and verify "
            "that the published key type is supported."
        )
    )

    findings.append(finding)

    return {
        "posture": "UNKNOWN",
        "risk": "MEDIUM",
        "findings": findings
    }


# ---------------------------------------------------------
# Build Selector Result
# ---------------------------------------------------------

def build_selector_result(
    selector,
    dns_result,
    validation,
    security
):
    """
    Build the normalized selector result returned
    to the rest of the Email Security Auditor.
    """

    return {
        "selector": selector,
        "record": dns_result.get("record"),
        "record_type": dns_result.get("record_type"),
        "cname_target": dns_result.get("cname_target"),
        "version": validation.get("version"),
        "key_type": validation.get("key_type"),
        "public_key_present": validation.get(
            "public_key_present"
        ),
        "key_length": validation.get(
            "key_length"
        ),
        "valid": validation.get("valid"),
        "posture": security.get("posture"),
        "risk": security.get("risk"),
        "reason": validation.get("reason")
    }


# ---------------------------------------------------------
# Determine Overall Posture
# ---------------------------------------------------------

def determine_overall_result(selectors):
    """
    Determine overall DKIM posture and risk.

    Priority:

        WEAK > UNKNOWN > STRONG

    Risk:

        HIGH > MEDIUM > LOW
    """

    if not selectors:
        return "UNKNOWN", "UNKNOWN"

    postures = [
        item.get("posture")
        for item in selectors
    ]

    risks = [
        item.get("risk")
        for item in selectors
    ]

    # -----------------------------------------------------
    # Overall posture
    # -----------------------------------------------------

    if "WEAK" in postures:
        overall_posture = "WEAK"

    elif "UNKNOWN" in postures:
        overall_posture = "UNKNOWN"

    elif "STRONG" in postures:
        overall_posture = "STRONG"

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

def analyze_dkim(domain, selector=None):

    domain = domain.strip().lower().rstrip(".")

    # Clean user-provided selector
    if selector:
        selector = selector.strip().lower().rstrip(".")

    selectors = []
    all_findings = []

    # =====================================================
    # MODE 1: USER-PROVIDED SELECTOR
    # =====================================================

    if selector:

        records = lookup_dkim_record(
            domain,
            selector
        )

        # -------------------------------------------------
        # User selector provided but no DNS record found
        # -------------------------------------------------

        if not records:

            finding = create_dkim_finding(
                title="DKIM record not found for the provided selector",
                severity="NA",
                risk=(
                    f"No DKIM TXT or CNAME record was found at "
                    f"{selector}._domainkey.{domain}."
                ),
                description=(
                    "The user-provided DKIM selector could not "
                    "be resolved to a DKIM public key."
                ),
                recommendation=(
                    "Verify that the DKIM selector is correct "
                    "and that the corresponding DKIM DNS record "
                    "is published."
                )
            )

            all_findings.append(finding)

            return {
                "status": "success",
                "posture": "MISSING",
                "selectors": [],
                "findings": all_findings,
                "risk": "NA"
            }

        # -------------------------------------------------
        # Validate user-provided selector
        # -------------------------------------------------

        for dns_result in records:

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

            selectors.append(selector_result)

            append_unique_findings(
                all_findings,
                security.get("findings", [])
            )

        # -------------------------------------------------
        # Determine overall posture
        # -------------------------------------------------

        overall_posture, overall_risk = (
            determine_overall_result(selectors)
        )

        return {
            "status": "success",
            "posture": overall_posture,
            "selectors": selectors,
            "findings": all_findings,
            "risk": overall_risk
        }

    # =====================================================
    # MODE 2: AUTOMATIC SELECTOR DISCOVERY
    # =====================================================

    for candidate in DKIM_SELECTORS:

        records = lookup_dkim_record(
            domain,
            candidate
        )

        if not records:
            continue

        for dns_result in records:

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

            selectors.append(selector_result)

            append_unique_findings(
                all_findings,
                security.get("findings", [])
            )

    # =====================================================
    # AUTOMATIC DISCOVERY FAILED
    # =====================================================

    if not selectors:

        finding = create_dkim_finding(
            title="DKIM selector could not be automatically discovered",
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
                "Enter the DKIM selector used by your "
                "email provider and run the DKIM check again."
            )
        )

        all_findings.append(finding)

        return {
            "status": "success",
            "posture": "UNKNOWN",
            "selectors": [],
            "findings": all_findings,
            "risk": "UNKNOWN"
        }

    # =====================================================
    # DETERMINE AUTOMATIC DISCOVERY RESULT
    # =====================================================

    overall_posture, overall_risk = (
        determine_overall_result(selectors)
    )

    return {
        "status": "success",
        "posture": overall_posture,
        "selectors": selectors,
        "findings": all_findings,
        "risk": overall_risk
    }
