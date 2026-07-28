document.addEventListener("DOMContentLoaded", () => {
    // Global State
    let currentMode = "standard_e2ee";
    let activeProtections = ["aes256", "key_exchange", "e2ee"];
    let isAnimatingSequence = false;

    // Theme State
    const THEME_KEY = "e2ee_auditor_theme";
    const htmlEl = document.documentElement;

    function applyTheme(theme) {
        if (theme === "light") {
            htmlEl.setAttribute("data-theme", "light");
        } else {
            htmlEl.removeAttribute("data-theme");
        }
        updateThemeIcon(theme);
    }

    function updateThemeIcon(theme) {
        const icon = document.getElementById("theme-toggle-icon");
        if (!icon) return;
        if (theme === "light") {
            icon.className = "fa-solid fa-sun";
        } else {
            icon.className = "fa-solid fa-moon";
        }
    }

    function toggleTheme() {
        const current = htmlEl.getAttribute("data-theme");
        const next = current === "light" ? "dark" : "light";
        applyTheme(next);
        try {
            localStorage.setItem(THEME_KEY, next);
        } catch (e) {
            // localStorage unavailable
        }
    }

    // Initialize theme from localStorage or system preference
    (function initTheme() {
        let savedTheme = null;
        try {
            savedTheme = localStorage.getItem(THEME_KEY);
        } catch (e) {
            // localStorage unavailable
        }
        if (savedTheme === "light" || savedTheme === "dark") {
            applyTheme(savedTheme);
        } else if (window.matchMedia && window.matchMedia("(prefers-color-scheme: light)").matches) {
            applyTheme("light");
        } else {
            applyTheme("dark");
        }
    })();

    // Bind toggle button
    const themeToggleBtn = document.getElementById("theme-toggle-btn");
    if (themeToggleBtn) {
        themeToggleBtn.addEventListener("click", toggleTheme);
    }

    // Protection Master Catalog (11 Control Items)
    const ALL_PROTECTIONS = [
        { id: "aes256", name: "AES-256 Encryption", icon: "fa-lock" },
        { id: "key_exchange", name: "Secure Key Exchange", icon: "fa-key" },
        { id: "e2ee", name: "End-to-End Encryption", icon: "fa-shield-halved" },
        { id: "onion_routing", name: "Onion Routing (simulation)", icon: "fa-layer-group" },
        { id: "vpn_tunnel", name: "VPN Tunnel (simulation)", icon: "fa-vault" },
        { id: "traffic_padding", name: "Traffic Padding", icon: "fa-cubes" },
        { id: "dummy_traffic", name: "Dummy Traffic Generation", icon: "fa-ghost" },
        { id: "packet_equalization", name: "Packet Size Equalization", icon: "fa-scale-balanced" },
        { id: "timing_obfuscation", name: "Timing Obfuscation", icon: "fa-stopwatch" },
        { id: "secure_relay", name: "Secure Relay", icon: "fa-server" },
        { id: "metadata_protection", name: "Metadata Protection (simulation)", icon: "fa-user-ninja" }
    ];

    // Global Chart.js instances
    let lineChart = null;
    let barChart = null;

    // Initialization
    initCharts();
    renderProtectionsGrid();
    fetchDashboardData();

    // ═══════════════ EVENT LISTENERS ═══════════════

    // Mode Selector Radio Change Listener
    const modeRadios = document.querySelectorAll('input[name="security-mode"]');
    modeRadios.forEach(radio => {
        radio.addEventListener("change", (e) => {
            if (isAnimatingSequence) return;
            currentMode = e.target.value;
            updateModeCardsUI();
            if (currentMode === "fully_secure") {
                activeProtections = ALL_PROTECTIONS.map(p => p.id);
                appendSecurityLog("Switched to Fully Secure Mode (Ideal Simulation). All 11 protections activated.");
            } else {
                activeProtections = ["aes256", "key_exchange", "e2ee"];
                appendSecurityLog("Switched to Standard E2EE Mode. AES-256 payload encryption active; metadata exposed.");
            }
            renderProtectionsGrid();
            fetchDashboardData();
        });
    });

    function updateModeCardsUI() {
        const cardStd = document.getElementById("card-mode-standard");
        const cardSec = document.getElementById("card-mode-secure");
        if (cardStd && cardSec) {
            if (currentMode === "fully_secure") {
                cardStd.classList.remove("active");
                cardSec.classList.add("active");
            } else {
                cardSec.classList.remove("active");
                cardStd.classList.add("active");
            }
        }
    }

    // Prominent "Apply Complete Security" CTA Button
    const applyCompleteBtn = document.getElementById("btn-apply-complete-security");
    if (applyCompleteBtn) {
        applyCompleteBtn.addEventListener("click", async () => {
            if (isAnimatingSequence) return;
            await runApplyCompleteSecuritySequence();
        });
    }

    // Form Submission
    const simForm = document.getElementById("sim-form");
    if (simForm) {
        simForm.addEventListener("submit", async (e) => {
            e.preventDefault();
            
            const btn = document.getElementById("btn-run-sim");
            btn.disabled = true;
            btn.innerHTML = `<i class="fa-solid fa-spinner fa-spin me-1"></i> Transmitting &amp; Evaluating...`;

            const sender = document.getElementById("sim-sender").value;
            const receiver = document.getElementById("sim-receiver").value;
            const passphrase = document.getElementById("sim-passphrase").value;
            const useE2ee = document.getElementById("sim-e2ee-toggle").checked;
            const message = document.getElementById("sim-message").value;

            try {
                const response = await fetch("/api/simulate", {
                    method: "POST",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify({
                        sender,
                        receiver,
                        passphrase,
                        use_e2ee: useE2ee,
                        message,
                        mode: currentMode,
                        active_protections: activeProtections
                    })
                });

                if (response.ok) {
                    const traceData = await response.json();
                    await animateSequentialPipeline(traceData);
                    updateSideChannelCard(traceData);
                    if (traceData.security) {
                        updateSecurityDashboard(traceData.security);
                    }
                    await fetchDashboardData();
                } else {
                    alert("Simulation request failed on server.");
                }
            } catch (err) {
                console.error("[main.js Error] Simulation failed:", err);
            } finally {
                btn.disabled = false;
                btn.innerHTML = `<i class="fa-solid fa-paper-plane me-1"></i> Transmit &amp; Evaluate Flow`;
            }
        });
    }

    // Purge Logs
    const purgeBtn = document.getElementById("btn-purge-logs");
    if (purgeBtn) {
        purgeBtn.addEventListener("click", async () => {
            if (confirm("Are you sure you want to purge all packet logs and reset the memory queue?")) {
                try {
                    const resp = await fetch("/api/clear", { method: "POST" });
                    if (resp.ok) {
                        resetPipelineUI();
                        fetchDashboardData();
                    }
                } catch (err) {
                    console.error("[main.js Error] Clear failed:", err);
                }
            }
        });
    }

    // ═══════════════ SEQUENTIAL 'APPLY COMPLETE SECURITY' ANIMATION ═══════════════

    async function runApplyCompleteSecuritySequence() {
        isAnimatingSequence = true;
        applyCompleteBtn.disabled = true;
        applyCompleteBtn.innerHTML = `<i class="fa-solid fa-spinner fa-spin me-2"></i> Activating Privacy Controls...`;

        // Switch active mode radio UI to fully_secure
        const fullySecureRadio = document.getElementById("mode-fully-secure");
        if (fullySecureRadio) fullySecureRadio.checked = true;
        currentMode = "fully_secure";
        updateModeCardsUI();

        activeProtections = [];
        renderProtectionsGrid();
        appendSecurityLog("=== STARTING SEQUENTIAL PRIVACY MECHANISM ACTIVATION ===");

        for (let i = 0; i < ALL_PROTECTIONS.length; i++) {
            const prot = ALL_PROTECTIONS[i];
            activeProtections.push(prot.id);

            // Highlight card
            const cardEl = document.getElementById(`prot-card-${prot.id}`);
            if (cardEl) cardEl.classList.add("pulsing");

            appendSecurityLog(`[STEP ${i + 1}/11 ACTIVATED] ${prot.name} enabled.`);
            renderProtectionsGrid();

            // Fetch dynamic recalculation metrics at each step
            await fetchDashboardData();

            await delay(350);
            if (cardEl) cardEl.classList.remove("pulsing");
        }

        appendSecurityLog("=== COMPLETE SECURITY ACTIVATED: 100% Confidentiality & 0% Metadata Exposure (Ideal Simulation) ===");
        applyCompleteBtn.disabled = false;
        applyCompleteBtn.innerHTML = `
            <i class="fa-solid fa-wand-magic-sparkles me-2"></i>
            <span class="h5 mb-0 fw-bold align-middle">Apply Complete Security</span>
            <div class="small mt-1 opacity-75">Sequentially enable all 11 protections with real-time dynamic animations</div>
        `;
        isAnimatingSequence = false;
    }

    // ═══════════════ UI RENDERING & UPDATES ═══════════════

    function renderProtectionsGrid() {
        const grid = document.getElementById("protections-grid");
        if (!grid) return;

        grid.innerHTML = "";
        ALL_PROTECTIONS.forEach(prot => {
            const isActive = activeProtections.includes(prot.id);
            const col = document.createElement("div");
            col.className = "col-md-3 col-sm-6";

            col.innerHTML = `
                <div class="protection-card ${isActive ? 'active' : 'inactive'}" id="prot-card-${prot.id}">
                    <div class="d-flex align-items-center gap-2">
                        <i class="fa-solid ${prot.icon} ${isActive ? 'text-success' : 'text-muted'}"></i>
                        <span class="prot-name">${prot.name}</span>
                    </div>
                    ${isActive 
                        ? '<span class="badge bg-success-subtle text-success border border-success"><i class="fa-solid fa-check me-1"></i>Active</span>' 
                        : '<span class="badge bg-secondary-subtle text-muted">Exposed</span>'
                    }
                </div>
            `;
            grid.appendChild(col);
        });

        const badge = document.getElementById("protections-count-badge");
        if (badge) {
            badge.innerText = `${activeProtections.length} / ${ALL_PROTECTIONS.length} Active`;
            badge.className = activeProtections.length === ALL_PROTECTIONS.length 
                ? "badge bg-success text-dark" 
                : "badge bg-cyan text-dark";
        }
    }

    function updateSecurityDashboard(sec) {
        // Metric Counters
        document.getElementById("metric-encryption").innerText = `${sec.encryption_score}%`;
        document.getElementById("metric-exposure").innerText = `${sec.exposure_score}%`;
        document.getElementById("metric-confidentiality").innerText = `${sec.confidentiality_score}%`;

        // Verdict Card
        const verdictBox = document.getElementById("verdict-box");
        document.getElementById("verdict-title-text").innerHTML = 
            `<i class="fa-solid ${sec.verdict === 'SECURE' ? 'fa-shield-check text-success' : 'fa-triangle-exclamation text-warning'} me-2"></i> ${sec.verdict_title}`;
        document.getElementById("verdict-desc-text").innerText = sec.verdict_description;
        document.getElementById("verdict-risk-badge").innerText = `RISK: ${sec.risk_level}`;

        if (sec.verdict === "VULNERABLE") {
            verdictBox.className = "soc-card verdict-card vulnerable";
        } else if (sec.verdict === "SECURE") {
            verdictBox.className = "soc-card verdict-card secure";
        } else {
            verdictBox.className = "soc-card verdict-card";
        }

        // Breach Detection Warning Panel Update
        const breachPanel = document.getElementById("breach-warning-panel");
        const breachTitle = document.getElementById("breach-title");
        const breachStatusBadge = document.getElementById("breach-status-badge");
        const breachDesc = document.getElementById("breach-desc");
        const exposedList = document.getElementById("exposed-fields-list");
        const iconBox = document.getElementById("breach-icon-box");

        if (sec.breach_detected || sec.exposure_score > 0) {
            breachPanel.className = "breach-panel breach-warning mb-4";
            iconBox.innerHTML = `<i class="fa-solid fa-triangle-exclamation"></i>`;
            breachTitle.innerText = "Potential privacy leakage detected.";
            breachStatusBadge.innerText = "LEAK DETECTED";
            breachStatusBadge.className = "badge bg-danger";
            breachDesc.innerText = "Network header metadata remains exposed. Passive eavesdroppers can trace identities, message frequency, and payload lengths.";

            exposedList.innerHTML = "";
            (sec.exposed_fields || []).forEach(field => {
                const span = document.createElement("span");
                span.className = "exposed-badge";
                span.innerHTML = `<i class="fa-solid fa-triangle-exclamation me-1"></i> ${field}`;
                exposedList.appendChild(span);
            });
        } else {
            breachPanel.className = "breach-panel breach-secure mb-4";
            iconBox.innerHTML = `<i class="fa-solid fa-shield-check"></i>`;
            breachTitle.innerText = "Complete End-to-End Confidentiality Achieved (Ideal Simulation)";
            breachStatusBadge.innerText = "100% PROTECTED";
            breachStatusBadge.className = "badge bg-success text-dark";
            breachDesc.innerText = "All communication data and metadata are protected. No exploitable information is exposed. Complete End-to-End Confidentiality achieved (Ideal Simulation).";

            exposedList.innerHTML = `<span class="shielded-badge"><i class="fa-solid fa-shield-check me-1"></i> Zero Privacy Leakage — Complete Anonymity Achieved</span>`;
        }

        // Update PDF export download link with current query parameters
        const pdfBtn = document.querySelector('a[href^="/api/report"]');
        if (pdfBtn) {
            pdfBtn.href = `/api/report?mode=${currentMode}&active_protections=${activeProtections.join(",")}`;
        }
    }

    function appendSecurityLog(msg) {
        const logBox = document.getElementById("security-event-log-container");
        if (!logBox) return;

        const ts = new Date().toLocaleTimeString();
        const line = document.createElement("div");
        line.innerHTML = `<span class="text-muted">[${ts}]</span> <span class="text-light">${msg}</span>`;
        logBox.appendChild(line);
        logBox.scrollTop = logBox.scrollHeight;
    }

    /**
     * Initializes empty Chart.js instances.
     */
    function initCharts() {
        const ctxLine = document.getElementById("chart-size-line").getContext("2d");
        lineChart = new Chart(ctxLine, {
            type: "line",
            data: {
                labels: [],
                datasets: [{
                    label: "Packet Size (Bytes)",
                    data: [],
                    borderColor: "#06b6d4",
                    backgroundColor: "rgba(6, 182, 212, 0.1)",
                    borderWidth: 2,
                    fill: true,
                    tension: 0.3
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: { legend: { display: false } },
                scales: {
                    x: { grid: { color: "#1f2937" }, ticks: { color: "#9ca3af", font: { size: 10 } } },
                    y: { grid: { color: "#1f2937" }, ticks: { color: "#9ca3af", font: { size: 10 } } }
                }
            }
        });

        const ctxBar = document.getElementById("chart-freq-bar").getContext("2d");
        barChart = new Chart(ctxBar, {
            type: "bar",
            data: {
                labels: ["Client -> Relay", "Relay -> Client"],
                datasets: [{
                    label: "Packet Count",
                    data: [0, 0],
                    backgroundColor: ["#06b6d4", "#f59e0b"],
                    borderRadius: 6
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: { legend: { display: false } },
                scales: {
                    x: { grid: { color: "#1f2937" }, ticks: { color: "#9ca3af", font: { size: 10 } } },
                    y: { grid: { color: "#1f2937" }, ticks: { color: "#9ca3af", font: { size: 10 } } }
                }
            }
        });
    }

    /**
     * Executes sequential step-by-step visual animation for pipeline stages.
     */
    async function animateSequentialPipeline(data) {
        resetPipelineUI();

        // Stage 1: Sender Input
        highlightStep("step-card-1", "active");
        document.getElementById("pipe-step-1").innerText = `Sender: ${data.wire_payload.sender}\nMessage: "${data.plaintext}"`;
        await delay(350);
        highlightStep("step-card-1", "success");

        // Stage 2: Encryption
        highlightStep("step-card-2", "active");
        if (data.use_e2ee && data.encrypted_payload) {
            document.getElementById("pipe-step-2").innerText = 
                `Algorithm: ${data.encrypted_payload.algorithm}\n` +
                `Enc Time: ${data.enc_time_ms} ms\n` +
                `IV/Nonce: ${data.encrypted_payload.nonce}\n` +
                `Auth Tag: ${data.encrypted_payload.tag}\n` +
                `Ciphertext: ${data.encrypted_payload.ciphertext.substring(0, 24)}...`;
        } else {
            document.getElementById("pipe-step-2").innerText = `[UNENCRYPTED]\nPlaintext Payload Transmission`;
        }
        await delay(350);
        highlightStep("step-card-2", "success");

        // Stage 3: Relay Wire Transmission
        highlightStep("step-card-3", "active");
        document.getElementById("pipe-step-3").innerText = 
            `Wire Payload Size: ${data.wire_size_bytes} Bytes\n` +
            `Destination: Relay Server Port 5000\n` +
            `Status: Stored in Relay Memory Queue`;
        await delay(350);
        highlightStep("step-card-3", "success");

        // Stage 4: Receiver Decryption
        highlightStep("step-card-4", "active");
        if (data.use_e2ee) {
            if (data.decryption_success) {
                document.getElementById("pipe-step-4").innerText = 
                    `Decrypted: "${data.decrypted}"\n` +
                    `Dec Time: ${data.dec_time_ms} ms\n` +
                    `Tag Verification: PASSED`;
                highlightStep("step-card-4", "success");
            } else {
                document.getElementById("pipe-step-4").innerText = `Decryption Failed: ${data.decrypted}`;
                highlightStep("step-card-4", "failed");
            }
        } else {
            document.getElementById("pipe-step-4").innerText = `Received Plaintext: "${data.decrypted}"`;
            highlightStep("step-card-4", "success");
        }
    }

    function updateSideChannelCard(data) {
        document.getElementById("side-wire-size").innerText = `${data.wire_size_bytes} B`;
        document.getElementById("side-inferred-len").innerText = `${data.estimated_plaintext_len} chars`;
        document.getElementById("side-actual-len").innerText = `${data.actual_plaintext_len} chars`;
    }

    function highlightStep(cardId, state) {
        const card = document.getElementById(cardId);
        if (!card) return;
        card.classList.remove("active", "success", "failed");
        if (state) card.classList.add(state);
    }

    function resetPipelineUI() {
        ["step-card-1", "step-card-2", "step-card-3", "step-card-4"].forEach(id => highlightStep(id, ""));
        document.getElementById("pipe-step-1").innerText = "Awaiting send execution...";
        document.getElementById("pipe-step-2").innerText = "Awaiting encryption...";
        document.getElementById("pipe-step-3").innerText = "Awaiting packet transmit...";
        document.getElementById("pipe-step-4").innerText = "Awaiting verification...";
    }

    /**
     * Fetches statistics, packet feed, verdict, and updates Chart.js charts.
     */
    async function fetchDashboardData() {
        try {
            const queryUrl = `/api/dashboard-data?mode=${currentMode}&active_protections=${activeProtections.join(",")}`;
            const resp = await fetch(queryUrl);
            if (!resp.ok) return;

            const data = await resp.json();

            // Update Sniffer Badge
            const badge = document.getElementById("sniffer-status-badge");
            if (badge) {
                if (data.sniffer_mode === "real") {
                    badge.className = "badge bg-success text-dark px-3 py-2";
                    badge.innerHTML = `<i class="fa-solid fa-satellite-dish me-1"></i> Sniffer: ACTIVE (Scapy Raw Socket)`;
                } else {
                    badge.className = "badge bg-dark border border-cyan text-cyan px-3 py-2";
                    badge.innerHTML = `<i class="fa-solid fa-satellite-dish me-1"></i> Sniffer: ACTIVE (Simulated Transaction Mode)`;
                }
            }

            // Update Counter Metrics
            document.getElementById("metric-messages").innerText = data.stats.total_messages || data.messages.length;
            document.getElementById("metric-packets").innerText = data.stats.total_packets;

            if (data.security) {
                updateSecurityDashboard(data.security);
            }

            // Update Technical Observations
            const obsList = document.getElementById("verdict-observations-list");
            if (obsList) {
                obsList.innerHTML = "";
                (data.stats.observations || []).forEach(obs => {
                    const li = document.createElement("li");
                    li.innerText = obs;
                    obsList.appendChild(li);
                });
            }

            // Update Packet Table
            const tbody = document.getElementById("packet-table-body");
            if (tbody) {
                tbody.innerHTML = "";
                if (!data.packets || data.packets.length === 0) {
                    tbody.innerHTML = `<tr><td colspan="8" class="text-center text-muted py-3">No packet captures stored. Run a simulation to log traffic.</td></tr>`;
                } else {
                    data.packets.forEach(pkt => {
                        const tr = document.createElement("tr");
                        tr.innerHTML = `
                            <td>${pkt.Timestamp}</td>
                            <td class="font-mono text-cyan">${pkt["Source IP"]}</td>
                            <td class="font-mono text-cyan">${pkt["Destination IP"]}</td>
                            <td class="font-mono">${pkt["Source Port"]}</td>
                            <td class="font-mono">${pkt["Destination Port"]}</td>
                            <td><span class="badge bg-secondary">${pkt.Protocol}</span></td>
                            <td class="font-mono fw-bold text-light">${pkt["Packet Size"]} B</td>
                            <td><span class="badge bg-dark border border-cyan text-cyan">${pkt["Traffic Direction"]}</span></td>
                        `;
                        tbody.appendChild(tr);
                    });
                }
            }

            // Update Chart.js Data
            if (lineChart && barChart && data.packets && data.packets.length > 0) {
                const reversedPkts = [...data.packets].reverse();
                lineChart.data.labels = reversedPkts.map((_, i) => `#${i + 1}`);
                lineChart.data.datasets[0].data = reversedPkts.map(p => p["Packet Size"]);
                lineChart.update();

                const clientToRelay = data.packets.filter(p => p["Traffic Direction"] === "Client -> Relay").length;
                const relayToClient = data.packets.filter(p => p["Traffic Direction"] === "Relay -> Client").length;
                barChart.data.datasets[0].data = [clientToRelay, relayToClient];
                barChart.update();
            }

        } catch (err) {
            console.error("[main.js Error] Fetching dashboard data failed:", err);
        }
    }

    function delay(ms) {
        return new Promise(resolve => setTimeout(resolve, ms));
    }
});
