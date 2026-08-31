const auditButton = document.getElementById("audit-button");
const domainInput = document.getElementById("domain");

const loading = document.getElementById("loading");
const results = document.getElementById("results");
const errorMessage = document.getElementById("error-message");


// ---------------------------------------------------------
// Run Audit
// ---------------------------------------------------------

async function runAudit() {

    const domain = domainInput.value.trim();

    // Validate input
    if (!domain) {
        showError("Please enter a domain.");
        return;
    }

    // Reset UI
    hideError();
    results.classList.add("hidden");
    loading.classList.remove("hidden");

    auditButton.disabled = true;
    auditButton.textContent = "Analyzing...";

    try {

        const response = await fetch(
            "/api/email-security",
            {
                method: "POST",

                headers: {
                    "Content-Type": "application/json"
                },

                body: JSON.stringify({
                    domain: domain
                })
            }
        );

        const data = await response.json();

        if (!response.ok || data.status !== "success") {

            throw new Error(
                data.error || "Email security analysis failed."
            );
        }

        displayResults(data.result);

    } catch (error) {

        showError(error.message);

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

    document.getElementById("audited-domain").textContent =
        result.domain;

    document.getElementById("score").textContent =
        `${result.score}/100`;

    document.getElementById("risk-level").textContent =
        result.risk_level;


    // Security posture

    document.getElementById("mx-status").textContent =
        result.posture.mx;

    document.getElementById("spf-status").textContent =
        result.posture.spf;

    document.getElementById("dmarc-status").textContent =
        result.posture.dmarc;


    // Summary

    document.getElementById("summary").textContent =
        result.summary;


    // Findings

    displayFindings(result.findings);


    results.classList.remove("hidden");
}


// ---------------------------------------------------------
// Display Findings
// ---------------------------------------------------------

function displayFindings(findings) {

    const findingsContainer =
        document.getElementById("findings");

    findingsContainer.innerHTML = "";


    if (!findings || findings.length === 0) {

        const noIssues = document.createElement("div");

        noIssues.className = "no-findings";

        noIssues.textContent =
            "No security issues were identified in the current audit.";

        findingsContainer.appendChild(noIssues);

        return;
    }


    findings.forEach(finding => {

        const card = document.createElement("div");

        card.className = "finding-card";


        card.innerHTML = `

            <div class="finding-header">

                <div>

                    <span class="finding-category">
                        ${escapeHtml(finding.category)}
                    </span>

                    <h3>
                        ${escapeHtml(finding.title)}
                    </h3>

                </div>

                <span class="severity ${finding.severity.toLowerCase()}">
                    ${escapeHtml(finding.severity)}
                </span>

            </div>


            <p class="finding-risk">
                ${escapeHtml(finding.risk)}
            </p>


            <p>
                ${escapeHtml(finding.description)}
            </p>


            <div class="recommendation">

                <strong>
                    Recommended Action
                </strong>

                <p>
                    ${escapeHtml(finding.recommendation)}
                </p>

            </div>

        `;

        findingsContainer.appendChild(card);

    });
}


// ---------------------------------------------------------
// Error Handling
// ---------------------------------------------------------

function showError(message) {

    errorMessage.textContent = message;

    errorMessage.classList.remove("hidden");
}


function hideError() {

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

auditButton.addEventListener(
    "click",
    runAudit
);


domainInput.addEventListener(
    "keydown",
    event => {

        if (event.key === "Enter") {
            runAudit();
        }

    }
);
