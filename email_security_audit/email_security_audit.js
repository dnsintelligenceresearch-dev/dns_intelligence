const auditButton = document.getElementById("audit-button");
const domainInput = document.getElementById("domain");
const dkimSelectorInput = document.getElementById("dkim-selector");

const loading = document.getElementById("loading");
const results = document.getElementById("results");
const errorMessage = document.getElementById("error-message");
const generateReportButton = document.getElementById("generate-report-button");

let latestAuditResult = null;

// ---------------------------------------------------------
// Run Audit
// ---------------------------------------------------------

async function runAudit() {
    if (!domainInput || !loading || !results || !errorMessage || !auditButton) {
        return;
    }

    const domain = domainInput.value.trim();
    const dkimSelector = dkimSelectorInput ? dkimSelectorInput.value.trim() : "";

    // -----------------------------------------------------
    // Validate domain
    // -----------------------------------------------------

    if (!domain) {
        showError("Please enter a domain.");
        return;
    }

    // -----------------------------------------------------
    // Reset UI
    // -----------------------------------------------------

    hideError();
    results.classList.add("hidden");
    loading.classList.remove("hidden");

    auditButton.disabled = true;
    auditButton.textContent = "Analyzing...";

    try {
        // -------------------------------------------------
        // Build request
        // -------------------------------------------------

        const requestBody = {
            domain: domain
        };

        // -------------------------------------------------
        // Add DKIM selector only when provided
        // -------------------------------------------------

        if (dkimSelector) {
            requestBody.dkim_selector = dkimSelector;
        }

        // -------------------------------------------------
        // Send API request
        // -------------------------------------------------

        const response = await fetch("/api/email-security", {
            method: "POST",
            headers: {
                "Content-Type": "application/json"
            },
            body: JSON.stringify(requestBody)
        });

        const data = await response.json();

        // -------------------------------------------------
        // Handle API error
        // -------------------------------------------------

        if (!response.ok || data.status !== "success") {
            throw new Error(data.error || "Email security analysis failed.");
        }

        // -------------------------------------------------
        // Display results
        // -------------------------------------------------

        displayResults(data.result);
    } catch (error) {
        showError(error.message || "An unexpected error occurred.");
    } finally {
        loading.classList.add("hidden");
        auditButton.disabled = false;
        auditButton.textContent = "Run Audit";
    }
}

// ---------------------------------------------------------
// Display Results
// ---------------------------------------------------------

function displayResults(result) {
    latestAuditResult = result;

    // -----------------------------------------------------
    // Basic result information
    // -----------------------------------------------------

    const auditedDomain = document.getElementById("audited-domain");
    if (auditedDomain) {
        auditedDomain.textContent = result.domain;
    }

    // -----------------------------------------------------
    // Score
    // -----------------------------------------------------

    const scoreElement = document.getElementById("score");
    if (scoreElement) {
        if (result.score === null || result.score === undefined) {
            scoreElement.textContent = "N/A";
        } else {
            scoreElement.textContent = `${result.score}/100`;
        }
    }

    // -----------------------------------------------------
    // Risk Level
    // -----------------------------------------------------

    const riskLevelElement = document.getElementById("risk-level");
    if (riskLevelElement) {
        riskLevelElement.textContent = result.risk_level || "UNKNOWN";
    }

    // -----------------------------------------------------
    // Security Posture
    // -----------------------------------------------------

    const posture = result.posture || {};

    const mxStatus = document.getElementById("mx-status");
    if (mxStatus) {
        mxStatus.textContent = posture.mx || "UNKNOWN";
    }

    const spfStatus = document.getElementById("spf-status");
    if (spfStatus) {
        spfStatus.textContent = posture.spf || "UNKNOWN";
    }

    const dkimStatus = document.getElementById("dkim-status");
    if (dkimStatus) {
        dkimStatus.textContent = posture.dkim || "UNKNOWN";
    }

    const dmarcStatus = document.getElementById("dmarc-status");
    if (dmarcStatus) {
        dmarcStatus.textContent = posture.dmarc || "UNKNOWN";
    }

    // -----------------------------------------------------
    // DKIM Details
    // -----------------------------------------------------

    displayDkimDetails(result);

    // -----------------------------------------------------
    // Summary
    // -----------------------------------------------------

    const summaryElement = document.getElementById("summary");
    if (summaryElement) {
        summaryElement.textContent = result.summary || "No summary available.";
    }

    // -----------------------------------------------------
    // Findings
    // -----------------------------------------------------

    displayFindings(result.findings || []);

    // -----------------------------------------------------
    // Show results
    // -----------------------------------------------------

    results.classList.remove("hidden");
}

// ---------------------------------------------------------
// Display DKIM Details
// ---------------------------------------------------------

function displayDkimDetails(result) {
    const container = document.getElementById("dkim-details");

    if (!container) {
        return;
    }

    container.innerHTML = "";

    const dkim = result.checks && result.checks.dkim;

    if (!dkim) {
        container.innerHTML = `
            <p>
                DKIM information is not available.
            </p>
        `;
        return;
    }

    const selectors = dkim.selectors || [];

    if (selectors.length === 0) {
        const message =
            dkim.findings && dkim.findings.length > 0
                ? dkim.findings[0].description
                : "No DKIM selector was detected.";

        container.innerHTML = `
            <p>
                <strong>Status:</strong>
                ${escapeHtml(dkim.posture || "UNKNOWN")}
            </p>

            <p>
                ${escapeHtml(message)}
            </p>
        `;
        return;
    }

    selectors.forEach(item => {
        const selector = escapeHtml(item.selector || "Unknown");
        const keyType = escapeHtml(item.key_type || "Unknown");
        const keyLength = item.key_length ? `${item.key_length}-bit` : "Unknown";
        const publicKey = item.public_key_present ? "Present" : "Not Present";
        const posture = escapeHtml(item.posture || "UNKNOWN");
        const risk = escapeHtml(item.risk || "UNKNOWN");

        const card = document.createElement("div");
        card.className = "dkim-detail-card";

        card.innerHTML = `
            <p>
                <strong>Selector:</strong>
                ${selector}
            </p>

            <p>
                <strong>Public Key:</strong>
                ${publicKey}
            </p>

            <p>
                <strong>Key Type:</strong>
                ${keyType}
            </p>

            <p>
                <strong>Key Length:</strong>
                ${keyLength}
            </p>

            <p>
                <strong>Posture:</strong>
                ${posture}
            </p>

            <p>
                <strong>Risk:</strong>
                ${risk}
            </p>
        `;

        container.appendChild(card);
    });
}

// ---------------------------------------------------------
// Display Findings
// ---------------------------------------------------------

function displayFindings(findings) {
    const findingsContainer = document.getElementById("findings");

    if (!findingsContainer) {
        return;
    }

    findingsContainer.innerHTML = "";

    if (!findings || findings.length === 0) {
        const noIssues = document.createElement("div");
        noIssues.className = "no-findings";
        noIssues.textContent = "No security issues were identified in the current audit.";
        findingsContainer.appendChild(noIssues);
        return;
    }

    findings.forEach(finding => {
        const card = document.createElement("div");
        card.className = "finding-card";

        const severity = escapeHtml(finding.severity || "UNKNOWN");

        card.innerHTML = `
            <div class="finding-header">
                <div>
                    <span class="finding-category">
                        ${escapeHtml(finding.category || "General")}
                    </span>

                    <h3>
                        ${escapeHtml(finding.title || "Security Finding")}
                    </h3>
                </div>

                <span class="severity ${severity.toLowerCase()}">
                    ${severity}
                </span>
            </div>

            <p class="finding-risk">
                ${escapeHtml(finding.risk || "Unknown risk")}
            </p>

            <p>
                ${escapeHtml(finding.description || "No description provided.")}
            </p>

            <div class="recommendation">
                <strong>Recommended Action</strong>
                <p>
                    ${escapeHtml(finding.recommendation || "Review this finding and apply the recommended remediation steps.")}
                </p>
            </div>
        `;

        findingsContainer.appendChild(card);
    });
}

// ---------------------------------------------------------
// Generate Professional PDF Report
// ---------------------------------------------------------

async function generateProfessionalReport() {
    if (!latestAuditResult) {
        showError("Please run an email security audit first.");
        return;
    }

    if (!generateReportButton) {
        return;
    }

    generateReportButton.disabled = true;
    generateReportButton.textContent = "Generating Report...";

    try {
        const response = await fetch("/api/email-security/report", {
            method: "POST",
            headers: {
                "Content-Type": "application/json"
            },
            body: JSON.stringify({
                result: latestAuditResult
            })
        });

        if (!response.ok) {
            let errorMessageText = "Unable to generate the professional report.";

            try {
                const data = await response.json();
                if (data.error) {
                    errorMessageText = data.error;
                }
            } catch (error) {
                // Response was not JSON; keep the default message.
            }

            throw new Error(errorMessageText);
        }

        const blob = await response.blob();
        const url = window.URL.createObjectURL(blob);
        const link = document.createElement("a");

        link.href = url;

        const domain = latestAuditResult.domain ? latestAuditResult.domain : "domain";
        link.download = `${domain}_email_security_report.pdf`;

        document.body.appendChild(link);
        link.click();
        link.remove();

        window.URL.revokeObjectURL(url);
    } catch (error) {
        console.error("Professional report generation error:", error);
        showError(error.message || "Unable to generate the professional report.");
    } finally {
        if (generateReportButton) {
            generateReportButton.disabled = false;
            generateReportButton.textContent = "Generate Professional Report";
        }
    }
}

// ---------------------------------------------------------
// Error Handling
// ---------------------------------------------------------

function showError(message) {
    if (!errorMessage) {
        return;
    }

    errorMessage.textContent = message;
    errorMessage.classList.remove("hidden");
}

function hideError() {
    if (!errorMessage) {
        return;
    }

    errorMessage.textContent = "";
    errorMessage.classList.add("hidden");
}

// ---------------------------------------------------------
// Basic HTML Escaping
// ---------------------------------------------------------

function escapeHtml(value) {
    const div = document.createElement("div");
    div.textContent = value ?? "";
    return div.innerHTML;
}

// ---------------------------------------------------------
// Events
// ---------------------------------------------------------

if (auditButton) {
    auditButton.addEventListener("click", runAudit);
}

if (generateReportButton) {
    generateReportButton.addEventListener("click", generateProfessionalReport);
}

if (domainInput) {
    domainInput.addEventListener("keydown", event => {
        if (event.key === "Enter") {
            runAudit();
        }
    });
}

if (dkimSelectorInput) {
    dkimSelectorInput.addEventListener("keydown", event => {
        if (event.key === "Enter") {
            runAudit();
        }
    });
}

