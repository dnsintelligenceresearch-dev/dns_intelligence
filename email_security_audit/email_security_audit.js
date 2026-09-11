const auditButton = document.getElementById("audit-button");
const domainInput = document.getElementById("domain");
const dkimSelectorInput = document.getElementById("dkim-selector");

const loading = document.getElementById("loading");
const results = document.getElementById("results");
const errorMessage = document.getElementById("error-message");

// ---------------------------------------------------------
// Run Audit
// ---------------------------------------------------------

async function runAudit() {

const domain = domainInput.value.trim();
const dkimSelector = dkimSelectorInput
    ? dkimSelectorInput.value.trim()
    : "";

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

    const response = await fetch(
        "/api/email-security",
        {
            method: "POST",

            headers: {
                "Content-Type": "application/json"
            },

            body: JSON.stringify(requestBody)
        }
    );


    const data = await response.json();


    // -------------------------------------------------
    // Handle API error
    // -------------------------------------------------

    if (!response.ok || data.status !== "success") {

        throw new Error(
            data.error ||
            "Email security analysis failed."
        );
    }


    // -------------------------------------------------
    // Display results
    // -------------------------------------------------

    displayResults(data.result);


} catch (error) {

    showError(
        error.message ||
        "An unexpected error occurred."
    );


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

// -----------------------------------------------------
// Basic result information
// -----------------------------------------------------

document.getElementById("audited-domain").textContent =
    result.domain;


// -----------------------------------------------------
// Score
// -----------------------------------------------------

if (result.score === null || result.score === undefined) {

    document.getElementById("score").textContent =
        "N/A";

} else {

    document.getElementById("score").textContent =
        `${result.score}/100`;
}


// -----------------------------------------------------
// Risk Level
// -----------------------------------------------------

document.getElementById("risk-level").textContent =
    result.risk_level || "UNKNOWN";


// -----------------------------------------------------
// Security Posture
// -----------------------------------------------------

const posture = result.posture || {};


document.getElementById("mx-status").textContent =
    posture.mx || "UNKNOWN";


document.getElementById("spf-status").textContent =
    posture.spf || "UNKNOWN";


document.getElementById("dkim-status").textContent =
    posture.dkim || "UNKNOWN";


document.getElementById("dmarc-status").textContent =
    posture.dmarc || "UNKNOWN";


// -----------------------------------------------------
// DKIM Details
// -----------------------------------------------------

displayDkimDetails(
    result
);


// -----------------------------------------------------
// Summary
// -----------------------------------------------------

document.getElementById("summary").textContent =
    result.summary || "No summary available.";


// -----------------------------------------------------
// Findings
// -----------------------------------------------------

displayFindings(
    result.findings || []
);


// -----------------------------------------------------
// Show results
// -----------------------------------------------------

results.classList.remove("hidden");

}

// ---------------------------------------------------------
// Display DKIM Details
// ---------------------------------------------------------

function displayDkimDetails(result) {

const container =
    document.getElementById("dkim-details");


if (!container) {
    return;
}


container.innerHTML = "";


// -----------------------------------------------------
// Get DKIM check result
// -----------------------------------------------------

const dkim =
    result.checks &&
    result.checks.dkim;


// No DKIM data
if (!dkim) {

    container.innerHTML = `
        <p>
            DKIM information is not available.
        </p>
    `;

    return;
}


const selectors =
    dkim.selectors || [];


// -----------------------------------------------------
// No selector discovered
// -----------------------------------------------------

if (selectors.length === 0) {

    const message =
        dkim.findings &&
        dkim.findings.length > 0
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


// -----------------------------------------------------
// Display discovered selectors
// -----------------------------------------------------

selectors.forEach(item => {

    const selector = escapeHtml(
        item.selector || "Unknown"
    );

    const keyType = escapeHtml(
        item.key_type || "Unknown"
    );

    const keyLength =
        item.key_length
            ? `${item.key_length}-bit`
            : "Unknown";


    const publicKey =
        item.public_key_present
            ? "Present"
            : "Not Present";


    const posture =
        escapeHtml(
            item.posture || "UNKNOWN"
        );


    const risk =
        escapeHtml(
            item.risk || "UNKNOWN"
        );


    const card =
        document.createElement("div");


    card.className =
        "dkim-detail-card";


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

const findingsContainer =
    document.getElementById("findings");


findingsContainer.innerHTML = "";


if (!findings || findings.length === 0) {

    const noIssues =
        document.createElement("div");


    noIssues.className =
        "no-findings";


    noIssues.textContent =
        "No security issues were identified in the current audit.";


    findingsContainer.appendChild(
        noIssues
    );

    return;
}


findings.forEach(finding => {

    const card =
        document.createElement("div");


    card.className =
        "finding-card";


    const severity =
        escapeHtml(
            finding.severity || "UNKNOWN"
        );


    card.innerHTML = `

        <div class="finding-header">

            <div>

                <span class="finding-category">
                    ${escapeHtml(
                        finding.category
                    )}
                </span>

                <h3>
                    ${escapeHtml(
                        finding.title
                    )}
                </h3>

            </div>

            <span class="severity ${severity.toLowerCase()}">
                ${severity}
            </span>

        </div>


        <p class="finding-risk">
            ${escapeHtml(
                finding.risk
            )}
        </p>


        <p>
            ${escapeHtml(
                finding.description
            )}
        </p>


        <div class="recommendation">

            <strong>
                Recommended Action
            </strong>

            <p>
                ${escapeHtml(
                    finding.recommendation
                )}
            </p>

        </div>

    `;


    findingsContainer.appendChild(
        card
    );

});

}

// ---------------------------------------------------------
// Error Handling
// ---------------------------------------------------------

function showError(message) {

errorMessage.textContent =
    message;


errorMessage.classList.remove(
    "hidden"
);

}

function hideError() {

errorMessage.textContent =
    "";


errorMessage.classList.add(
    "hidden"
);

}

// ---------------------------------------------------------
// Basic HTML Escaping
// ---------------------------------------------------------

function escapeHtml(value) {

const div =
    document.createElement("div");


div.textContent =
    value ?? "";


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

if (dkimSelectorInput) {

dkimSelectorInput.addEventListener(
    "keydown",
    event => {

        if (event.key === "Enter") {

            runAudit();

        }

    }
);

}
