
"""
Professional Email Security Audit PDF Report Generator

Generates a professional PDF report from the existing
Email Security Audit result produced by risk_engine.py.

The report generator does NOT calculate the security score
or risk level. It uses the values already produced by the
existing audit engine.
"""

from io import BytesIO
from datetime import datetime

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
    PageBreak,
    KeepTogether,
)


# =========================================================
# Report Configuration
# =========================================================

PAGE_WIDTH, PAGE_HEIGHT = A4

MARGIN_LEFT = 18 * mm
MARGIN_RIGHT = 18 * mm
MARGIN_TOP = 18 * mm
MARGIN_BOTTOM = 18 * mm


# =========================================================
# Helper: Safe Value
# =========================================================

def safe_value(value, default="N/A"):
    """
    Convert empty or missing values into a readable value.
    """

    if value is None:
        return default

    if isinstance(value, str) and not value.strip():
        return default

    return str(value)


# =========================================================
# Helper: Format Posture
# =========================================================

def format_posture(value):
    """
    Convert posture values such as:

        CONFIGURED
        STRONG
        WEAK
        UNKNOWN
        MISSING

    into readable report text.
    """

    if not value:
        return "Unknown"

    value = str(value).replace("_", " ").strip().lower()

    return value.title()


# =========================================================
# Helper: Escape ReportLab HTML
# =========================================================

def escape_text(value):
    """
    Escape characters that have special meaning in
    ReportLab Paragraph markup.
    """

    value = safe_value(value)

    return (
        value
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
    )


# =========================================================
# Styles
# =========================================================

def create_styles():
    """
    Create all PDF paragraph styles.
    """

    styles = getSampleStyleSheet()

    styles.add(
        ParagraphStyle(
            name="ReportTitle",
            parent=styles["Title"],
            fontName="Helvetica-Bold",
            fontSize=24,
            leading=29,
            alignment=TA_CENTER,
            textColor=colors.HexColor("#101828"),
            spaceAfter=8,
        )
    )

    styles.add(
        ParagraphStyle(
            name="ReportSubtitle",
            parent=styles["Normal"],
            fontName="Helvetica",
            fontSize=11,
            leading=16,
            alignment=TA_CENTER,
            textColor=colors.HexColor("#667085"),
            spaceAfter=20,
        )
    )

    styles.add(
        ParagraphStyle(
            name="SectionTitle",
            parent=styles["Heading2"],
            fontName="Helvetica-Bold",
            fontSize=16,
            leading=20,
            textColor=colors.HexColor("#101828"),
            spaceBefore=4,
            spaceAfter=10,
        )
    )

    styles.add(
        ParagraphStyle(
            name="SubsectionTitle",
            parent=styles["Heading3"],
            fontName="Helvetica-Bold",
            fontSize=12,
            leading=16,
            textColor=colors.HexColor("#344054"),
            spaceBefore=6,
            spaceAfter=6,
        )
    )

    styles.add(
        ParagraphStyle(
            name="BodyTextCustom",
            parent=styles["BodyText"],
            fontName="Helvetica",
            fontSize=9.5,
            leading=14,
            textColor=colors.HexColor("#475467"),
            spaceAfter=6,
        )
    )

    styles.add(
        ParagraphStyle(
            name="SmallText",
            parent=styles["BodyText"],
            fontName="Helvetica",
            fontSize=8,
            leading=11,
            textColor=colors.HexColor("#667085"),
        )
    )

    styles.add(
        ParagraphStyle(
            name="FindingTitle",
            parent=styles["Heading3"],
            fontName="Helvetica-Bold",
            fontSize=11,
            leading=15,
            textColor=colors.HexColor("#101828"),
            spaceAfter=5,
        )
    )

    styles.add(
        ParagraphStyle(
            name="FindingBody",
            parent=styles["BodyText"],
            fontName="Helvetica",
            fontSize=9,
            leading=13,
            textColor=colors.HexColor("#475467"),
            spaceAfter=4,
        )
    )

    styles.add(
        ParagraphStyle(
            name="Score",
            parent=styles["Normal"],
            fontName="Helvetica-Bold",
            fontSize=28,
            leading=32,
            alignment=TA_CENTER,
            textColor=colors.HexColor("#101828"),
        )
    )

    styles.add(
        ParagraphStyle(
            name="Risk",
            parent=styles["Normal"],
            fontName="Helvetica-Bold",
            fontSize=12,
            leading=16,
            alignment=TA_CENTER,
            textColor=colors.HexColor("#344054"),
        )
    )

    return styles


# =========================================================
# Footer
# =========================================================

def draw_footer(canvas, document):
    """
    Draw a consistent footer on every PDF page.
    """

    canvas.saveState()

    canvas.setStrokeColor(
        colors.HexColor("#E4E7EC")
    )

    canvas.setLineWidth(0.5)

    canvas.line(
        MARGIN_LEFT,
        12 * mm,
        PAGE_WIDTH - MARGIN_RIGHT,
        12 * mm,
    )

    canvas.setFont(
        "Helvetica",
        7.5
    )

    canvas.setFillColor(
        colors.HexColor("#667085")
    )

    canvas.drawString(
        MARGIN_LEFT,
        7.5 * mm,
        "DNS Intelligence | Email Security Audit"
    )

    canvas.drawRightString(
        PAGE_WIDTH - MARGIN_RIGHT,
        7.5 * mm,
        f"Page {document.page}"
    )

    canvas.restoreState()


# =========================================================
# Header
# =========================================================

def build_report_header(result, styles):
    """
    Build the report title and audit metadata.
    """

    domain = safe_value(
        result.get("domain")
    )

    audit_date = datetime.now().strftime(
        "%B %d, %Y"
    )

    elements = []

    elements.append(
        Spacer(1, 8 * mm)
    )

    elements.append(
        Paragraph(
            "DNS Intelligence",
            ParagraphStyle(
                "Brand",
                parent=styles["ReportSubtitle"],
                fontName="Helvetica-Bold",
                fontSize=11,
                textColor=colors.HexColor("#344054"),
                spaceAfter=5,
            )
        )
    )

    elements.append(
        Paragraph(
            "Business Email Security Audit",
            styles["ReportTitle"]
        )
    )

    elements.append(
        Paragraph(
            "Professional assessment of email authentication "
            "and domain email security configuration.",
            styles["ReportSubtitle"]
        )
    )

    metadata = [
        [
            Paragraph(
                "<b>Audited Domain</b>",
                styles["BodyTextCustom"]
            ),
            Paragraph(
                f"<b>{escape_text(domain)}</b>",
                styles["BodyTextCustom"]
            ),
        ],
        [
            Paragraph(
                "<b>Audit Date</b>",
                styles["BodyTextCustom"]
            ),
            Paragraph(
                audit_date,
                styles["BodyTextCustom"]
            ),
        ],
    ]

    table = Table(
        metadata,
        colWidths=[
            45 * mm,
            115 * mm,
        ],
    )

    table.setStyle(
        TableStyle(
            [
                (
                    "BACKGROUND",
                    (0, 0),
                    (-1, -1),
                    colors.HexColor("#F8FAFC"),
                ),
                (
                    "BOX",
                    (0, 0),
                    (-1, -1),
                    0.6,
                    colors.HexColor("#E4E7EC"),
                ),
                (
                    "INNERGRID",
                    (0, 0),
                    (-1, -1),
                    0.4,
                    colors.HexColor("#EAECF0"),
                ),
                (
                    "VALIGN",
                    (0, 0),
                    (-1, -1),
                    "MIDDLE",
                ),
                (
                    "LEFTPADDING",
                    (0, 0),
                    (-1, -1),
                    10,
                ),
                (
                    "RIGHTPADDING",
                    (0, 0),
                    (-1, -1),
                    10,
                ),
                (
                    "TOPPADDING",
                    (0, 0),
                    (-1, -1),
                    7,
                ),
                (
                    "BOTTOMPADDING",
                    (0, 0),
                    (-1, -1),
                    7,
                ),
            ]
        )
    )

    elements.append(table)

    elements.append(
        Spacer(1, 10 * mm)
    )

    return elements


# =========================================================
# Executive Summary
# =========================================================

def build_executive_summary(result, styles):
    """
    Build score, risk level, and overall assessment.
    """

    score = result.get("score")
    risk_level = safe_value(
        result.get("risk_level"),
        "UNDETERMINED"
    )

    summary = safe_value(
        result.get("summary"),
        "No summary available."
    )

    if score is None:
        score_display = "N/A"
    else:
        score_display = f"{score}/100"

    score_table = Table(
        [
            [
                Paragraph(
                    "SECURITY SCORE",
                    styles["SmallText"]
                ),
                Paragraph(
                    "RISK LEVEL",
                    styles["SmallText"]
                ),
            ],
            [
                Paragraph(
                    escape_text(score_display),
                    styles["Score"]
                ),
                Paragraph(
                    escape_text(risk_level),
                    styles["Risk"]
                ),
            ],
        ],
        colWidths=[
            78 * mm,
            78 * mm,
        ],
    )

    score_table.setStyle(
        TableStyle(
            [
                (
                    "BACKGROUND",
                    (0, 0),
                    (-1, -1),
                    colors.white,
                ),
                (
                    "BOX",
                    (0, 0),
                    (-1, -1),
                    0.7,
                    colors.HexColor("#E4E7EC"),
                ),
                (
                    "INNERGRID",
                    (0, 0),
                    (-1, -1),
                    0.5,
                    colors.HexColor("#EAECF0"),
                ),
                (
                    "ALIGN",
                    (0, 0),
                    (-1, -1),
                    "CENTER",
                ),
                (
                    "VALIGN",
                    (0, 0),
                    (-1, -1),
                    "MIDDLE",
                ),
                (
                    "TOPPADDING",
                    (0, 0),
                    (-1, -1),
                    9,
                ),
                (
                    "BOTTOMPADDING",
                    (0, 0),
                    (-1, -1),
                    9,
                ),
            ]
        )
    )

    elements = [
        Paragraph(
            "Executive Summary",
            styles["SectionTitle"]
        ),
        score_table,
        Spacer(1, 7 * mm),
        Paragraph(
            "Overall Assessment",
            styles["SubsectionTitle"]
        ),
        Paragraph(
            escape_text(summary),
            styles["BodyTextCustom"]
        ),
    ]

    return elements


# =========================================================
# Security Posture
# =========================================================

def build_security_posture(result, styles):
    """
    Build MX, SPF, DKIM, and DMARC posture table.
    """

    posture = result.get("posture") or {}

    checks = [
        ("MX", posture.get("mx")),
        ("SPF", posture.get("spf")),
        ("DKIM", posture.get("dkim")),
        ("DMARC", posture.get("dmarc")),
    ]

    data = [
        [
            Paragraph("<b>Control</b>", styles["BodyTextCustom"]),
            Paragraph("<b>Posture</b>", styles["BodyTextCustom"]),
        ]
    ]

    for control, value in checks:
        data.append(
            [
                Paragraph(
                    escape_text(control),
                    styles["BodyTextCustom"]
                ),
                Paragraph(
                    escape_text(
                        format_posture(value)
                    ),
                    styles["BodyTextCustom"]
                ),
            ]
        )

    table = Table(
        data,
        colWidths=[
            55 * mm,
            101 * mm,
        ],
    )

    table.setStyle(
        TableStyle(
            [
                (
                    "BACKGROUND",
                    (0, 0),
                    (-1, 0),
                    colors.HexColor("#F2F4F7"),
                ),
                (
                    "BOX",
                    (0, 0),
                    (-1, -1),
                    0.6,
                    colors.HexColor("#E4E7EC"),
                ),
                (
                    "INNERGRID",
                    (0, 0),
                    (-1, -1),
                    0.4,
                    colors.HexColor("#EAECF0"),
                ),
                (
                    "VALIGN",
                    (0, 0),
                    (-1, -1),
                    "MIDDLE",
                ),
                (
                    "LEFTPADDING",
                    (0, 0),
                    (-1, -1),
                    8,
                ),
                (
                    "RIGHTPADDING",
                    (0, 0),
                    (-1, -1),
                    8,
                ),
                (
                    "TOPPADDING",
                    (0, 0),
                    (-1, -1),
                    6,
                ),
                (
                    "BOTTOMPADDING",
                    (0, 0),
                    (-1, -1),
                    6,
                ),
            ]
        )
    )

    return [
        Paragraph(
            "Security Posture",
            styles["SectionTitle"]
        ),
        table,
    ]


# =========================================================
# Findings
# =========================================================

def build_findings(result, styles):
    """
    Build security findings and recommendations.
    """

    findings = result.get("findings") or []

    elements = [
        Paragraph(
            "Security Findings",
            styles["SectionTitle"]
        )
    ]

    if not findings:
        elements.append(
            Table(
                [
                    [
                        Paragraph(
                            "<b>No security issues were identified "
                            "in the current audit.</b>",
                            styles["BodyTextCustom"]
                        )
                    ]
                ],
                colWidths=[156 * mm],
                style=TableStyle(
                    [
                        (
                            "BACKGROUND",
                            (0, 0),
                            (-1, -1),
                            colors.HexColor("#F0FDF4"),
                        ),
                        (
                            "BOX",
                            (0, 0),
                            (-1, -1),
                            0.6,
                            colors.HexColor("#BBEFC8"),
                        ),
                        (
                            "LEFTPADDING",
                            (0, 0),
                            (-1, -1),
                            10,
                        ),
                        (
                            "RIGHTPADDING",
                            (0, 0),
                            (-1, -1),
                            10,
                        ),
                        (
                            "TOPPADDING",
                            (0, 0),
                            (-1, -1),
                            9,
                        ),
                        (
                            "BOTTOMPADDING",
                            (0, 0),
                            (-1, -1),
                            9,
                        ),
                    ]
                )
            )
        )

        return elements

    for index, finding in enumerate(findings, start=1):

        category = escape_text(
            finding.get("category")
        )

        title = escape_text(
            finding.get("title")
        )

        severity = escape_text(
            finding.get("severity")
        )

        risk = escape_text(
            finding.get("risk")
        )

        description = escape_text(
            finding.get("description")
        )

        recommendation = escape_text(
            finding.get("recommendation")
        )

        finding_content = [
            Paragraph(
                f"{index}. {title}",
                styles["FindingTitle"]
            ),
            Paragraph(
                f"<b>Category:</b> {category}",
                styles["FindingBody"]
            ),
            Paragraph(
                f"<b>Severity:</b> {severity}",
                styles["FindingBody"]
            ),
            Paragraph(
                f"<b>Risk:</b> {risk}",
                styles["FindingBody"]
            ),
            Paragraph(
                f"<b>Description:</b> {description}",
                styles["FindingBody"]
            ),
            Paragraph(
                f"<b>Recommended Action:</b> {recommendation}",
                styles["FindingBody"]
            ),
        ]

        finding_table = Table(
            [[finding_content]],
            colWidths=[156 * mm],
        )

        finding_table.setStyle(
            TableStyle(
                [
                    (
                        "BACKGROUND",
                        (0, 0),
                        (-1, -1),
                        colors.white,
                    ),
                    (
                        "BOX",
                        (0, 0),
                        (-1, -1),
                        0.6,
                        colors.HexColor("#E4E7EC"),
                    ),
                    (
                        "LEFTPADDING",
                        (0, 0),
                        (-1, -1),
                        10,
                    ),
                    (
                        "RIGHTPADDING",
                        (0, 0),
                        (-1, -1),
                        10,
                    ),
                    (
                        "TOPPADDING",
                        (0, 0),
                        (-1, -1),
                        9,
                    ),
                    (
                        "BOTTOMPADDING",
                        (0, 0),
                        (-1, -1),
                        9,
                    ),
                ]
            )
        )

        elements.append(
            KeepTogether(
                [
                    finding_table,
                    Spacer(1, 4 * mm),
                ]
            )
        )

    return elements


# =========================================================
# Technical Details
# =========================================================

def build_technical_details(result, styles):
    """
    Build technical DNS/email authentication details.
    """

    checks = result.get("checks") or {}

    elements = [
        PageBreak(),
        Paragraph(
            "Technical Details",
            styles["SectionTitle"]
        ),
    ]

    # -----------------------------------------------------
    # MX
    # -----------------------------------------------------

    mx = checks.get("mx") or {}

    elements.append(
        Paragraph(
            "MX Records",
            styles["SubsectionTitle"]
        )
    )

    mail_servers = mx.get("mail_servers") or []

    if mail_servers:
        mx_text = "<br/>".join(
            escape_text(server)
            for server in mail_servers
        )
    else:
        mx_text = "No mail servers detected."

    elements.append(
        Paragraph(
            mx_text,
            styles["BodyTextCustom"]
        )
    )

    # -----------------------------------------------------
    # SPF
    # -----------------------------------------------------

    spf = checks.get("spf") or {}

    elements.append(
        Paragraph(
            "SPF",
            styles["SubsectionTitle"]
        )
    )

    spf_records = spf.get("data") or []

    if spf_records:
        spf_text = "<br/>".join(
            escape_text(record)
            for record in spf_records
        )
    else:
        spf_text = "No SPF record detected."

    elements.append(
        Paragraph(
            f"<b>Policy:</b> "
            f"{escape_text(spf.get('policy'))}<br/>"
            f"<b>Record:</b><br/>{spf_text}",
            styles["BodyTextCustom"]
        )
    )

    # -----------------------------------------------------
    # DKIM
    # -----------------------------------------------------

    dkim = checks.get("dkim") or {}

    elements.append(
        Paragraph(
            "DKIM",
            styles["SubsectionTitle"]
        )
    )

    selectors = dkim.get("selectors") or []

    if not selectors:

        elements.append(
            Paragraph(
                "No DKIM selector was discovered by the current analyzer.",
                styles["BodyTextCustom"]
            )
        )

    else:

        dkim_data = [
            [
                Paragraph("<b>Selector</b>", styles["SmallText"]),
                Paragraph("<b>Key Type</b>", styles["SmallText"]),
                Paragraph("<b>Key Length</b>", styles["SmallText"]),
                Paragraph("<b>Valid</b>", styles["SmallText"]),
                Paragraph("<b>Posture</b>", styles["SmallText"]),
            ]
        ]

        for item in selectors:

            key_length = item.get("key_length")

            if key_length:
                key_length_text = f"{key_length}-bit"
            else:
                key_length_text = "N/A"

            dkim_data.append(
                [
                    Paragraph(
                        escape_text(
                            item.get("selector")
                        ),
                        styles["SmallText"]
                    ),
                    Paragraph(
                        escape_text(
                            item.get("key_type")
                        ),
                        styles["SmallText"]
                    ),
                    Paragraph(
                        escape_text(
                            key_length_text
                        ),
                        styles["SmallText"]
                    ),
                    Paragraph(
                        escape_text(
                            item.get("valid")
                        ),
                        styles["SmallText"]
                    ),
                    Paragraph(
                        escape_text(
                            format_posture(
                                item.get("posture")
                            )
                        ),
                        styles["SmallText"]
                    ),
                ]
            )

        dkim_table = Table(
            dkim_data,
            colWidths=[
                32 * mm,
                28 * mm,
                30 * mm,
                25 * mm,
                41 * mm,
            ],
        )

        dkim_table.setStyle(
            TableStyle(
                [
                    (
                        "BACKGROUND",
                        (0, 0),
                        (-1, 0),
                        colors.HexColor("#F2F4F7"),
                    ),
                    (
                        "BOX",
                        (0, 0),
                        (-1, -1),
                        0.6,
                        colors.HexColor("#E4E7EC"),
                    ),
                    (
                        "INNERGRID",
                        (0, 0),
                        (-1, -1),
                        0.4,
                        colors.HexColor("#EAECF0"),
                    ),
                    (
                        "VALIGN",
                        (0, 0),
                        (-1, -1),
                        "MIDDLE",
                    ),
                    (
                        "LEFTPADDING",
                        (0, 0),
                        (-1, -1),
                        5,
                    ),
                    (
                        "RIGHTPADDING",
                        (0, 0),
                        (-1, -1),
                        5,
                    ),
                    (
                        "TOPPADDING",
                        (0, 0),
                        (-1, -1),
                        5,
                    ),
                    (
                        "BOTTOMPADDING",
                        (0, 0),
                        (-1, -1),
                        5,
                    ),
                ]
            )
        )

        elements.append(dkim_table)

    # -----------------------------------------------------
    # DMARC
    # -----------------------------------------------------

    dmarc = checks.get("dmarc") or {}

    elements.append(
        Paragraph(
            "DMARC",
            styles["SubsectionTitle"]
        )
    )

    dmarc_records = dmarc.get("data") or []

    if dmarc_records:
        dmarc_text = "<br/>".join(
            escape_text(record)
            for record in dmarc_records
        )
    else:
        dmarc_text = "No DMARC record detected."

    elements.append(
        Paragraph(
            f"<b>Policy:</b> "
            f"{escape_text(dmarc.get('policy'))}<br/>"
            f"<b>Subdomain Policy:</b> "
            f"{escape_text(dmarc.get('subdomain_policy'))}<br/>"
            f"<b>Record:</b><br/>{dmarc_text}",
            styles["BodyTextCustom"]
        )
    )

    return elements


# =========================================================
# Recommendations
# =========================================================

def build_recommendations(result, styles):
    """
    Build a consolidated recommendations section from
    the existing findings.
    """

    findings = result.get("findings") or []

    elements = [
        PageBreak(),
        Paragraph(
            "Recommendations",
            styles["SectionTitle"]
        ),
        Paragraph(
            "The following actions are based on the security "
            "findings identified during this audit.",
            styles["BodyTextCustom"]
        ),
    ]

    recommendations = []

    for finding in findings:

        recommendation = finding.get(
            "recommendation"
        )

        if recommendation:
            recommendations.append(
                (
                    finding.get("severity"),
                    recommendation
                )
            )

    if not recommendations:

        elements.append(
            Paragraph(
                "No additional security recommendations "
                "were identified from the current audit.",
                styles["BodyTextCustom"]
            )
        )

        return elements

    for index, (severity, recommendation) in enumerate(
        recommendations,
        start=1
    ):

        elements.append(
            Paragraph(
                f"<b>{index}. "
                f"{escape_text(severity)}</b> — "
                f"{escape_text(recommendation)}",
                styles["BodyTextCustom"]
            )
        )

        elements.append(
            Spacer(1, 2 * mm)
        )

    return elements


# =========================================================
# Main PDF Generator
# =========================================================

def generate_email_security_report(result):
    """
    Generate a professional Email Security Audit PDF.

    Parameters
    ----------
    result : dict
        The final result returned by analyze_email_risk().

    Returns
    -------
    BytesIO
        PDF file stored in memory.
    """

    if not isinstance(result, dict):
        raise ValueError(
            "Audit result must be a dictionary."
        )

    buffer = BytesIO()

    document = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        rightMargin=MARGIN_RIGHT,
        leftMargin=MARGIN_LEFT,
        topMargin=MARGIN_TOP,
        bottomMargin=MARGIN_BOTTOM,
        title="Business Email Security Audit",
        author="DNS Intelligence",
        subject="Email Security Audit Report",
    )

    styles = create_styles()

    story = []

    # -----------------------------------------------------
    # Page 1
    # -----------------------------------------------------

    story.extend(
        build_report_header(
            result,
            styles
        )
    )

    story.extend(
        build_executive_summary(
            result,
            styles
        )
    )

    story.append(
        Spacer(1, 8 * mm)
    )

    story.extend(
        build_security_posture(
            result,
            styles
        )
    )

    # -----------------------------------------------------
    # Page 2+
    # -----------------------------------------------------

    story.append(
        PageBreak()
    )

    story.extend(
        build_findings(
            result,
            styles
        )
    )

    # -----------------------------------------------------
    # Technical Details
    # -----------------------------------------------------

    story.extend(
        build_technical_details(
            result,
            styles
        )
    )

    # -----------------------------------------------------
    # Recommendations
    # -----------------------------------------------------

    story.extend(
        build_recommendations(
            result,
            styles
        )
    )

    # -----------------------------------------------------
    # Build PDF
    # -----------------------------------------------------

    document.build(
        story,
        onFirstPage=draw_footer,
        onLaterPages=draw_footer,
    )

    buffer.seek(0)

    return buffer

