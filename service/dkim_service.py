"""
DKIM Discovery, Validation, and Security Analysis

Phase 1:
- Discover DKIM records using common selectors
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
    "google",
    "selector1",
    "selector2",
    "default",
    "k1",
    "s1",
    "s2",
    "dkim",
    "mail",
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
# DKIM DNS Lookup
# ---------------------------------------------------------

def lookup_dkim_record(domain, selector):
    """
    Look up a DKIM TXT record.

    Example:

        selector = google
        domain = example.com

    DNS query:

        google._domainkey.example.com
    """

    hostname = f"{selector}._domainkey.{domain}"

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

        key_data = base64.b64decode(
            public_key,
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
            "The current Phase 1 analyzer does not "
            "perform detailed validation for this key type."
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
                    f"No DKIM TXT record was found at "
                    f"{selector}._domainkey.{domain}."
                ),
                description=(
                    "The user-provided DKIM selector could not "
                    "be resolved to a DKIM public key."
                ),
                recommendation=(
                    "Verify that the DKIM selector is correct "
                    "and that the corresponding DKIM TXT record "
                    "is published in DNS."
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

        for record in records:

            validation = validate_dkim_record(record)

            security = analyze_dkim_security(
                validation,
                selector
            )

            selector_result = {
                "selector": selector,
                "record": record,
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

            selectors.append(selector_result)

            append_unique_findings(
                all_findings,
                security.get("findings", [])
            )

        # -------------------------------------------------
        # Determine overall posture
        # -------------------------------------------------

        postures = [
            item.get("posture")
            for item in selectors
        ]

        risks = [
            item.get("risk")
            for item in selectors
        ]

        if "WEAK" in postures:
            overall_posture = "WEAK"

        elif "UNKNOWN" in postures:
            overall_posture = "UNKNOWN"

        elif "STRONG" in postures:
            overall_posture = "STRONG"

        else:
            overall_posture = "UNKNOWN"

        if "HIGH" in risks:
            overall_risk = "HIGH"

        elif "MEDIUM" in risks:
            overall_risk = "MEDIUM"

        elif "LOW" in risks:
            overall_risk = "LOW"

        else:
            overall_risk = "UNKNOWN"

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

        for record in records:

            validation = validate_dkim_record(record)

            security = analyze_dkim_security(
                validation,
                candidate
            )

            selector_result = {
                "selector": candidate,
                "record": record,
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

    postures = [
        item.get("posture")
        for item in selectors
    ]

    risks = [
        item.get("risk")
        for item in selectors
    ]

    if "WEAK" in postures:
        overall_posture = "WEAK"

    elif "UNKNOWN" in postures:
        overall_posture = "UNKNOWN"

    else:
        overall_posture = "STRONG"

    if "HIGH" in risks:
        overall_risk = "HIGH"

    elif "MEDIUM" in risks:
        overall_risk = "MEDIUM"

    else:
        overall_risk = "LOW"

    return {
        "status": "success",
        "posture": overall_posture,
        "selectors": selectors,
        "findings": all_findings,
        "risk": overall_risk
    }
