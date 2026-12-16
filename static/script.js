let allAlerts = [];
let attackChartInstance = null;

async function fetchDashboardData() {
    const response = await fetch("/api/alerts");
    const data = await response.json();
    allAlerts = data.alerts;

    // KPI kartlarını güncelle
    document.getElementById("totalAlerts").textContent = data.stats.total_alerts;
    document.getElementById("openAlerts").textContent = data.stats.open_alerts;
    document.getElementById("criticalCount").textContent = data.stats.critical_count;
    document.getElementById("uniqueIps").textContent = data.stats.unique_ips;

    renderTable();
    renderChart();
}

function renderTable() {
    const filter = document.getElementById("severityFilter").value;
    const tbody = document.getElementById("alertsTableBody");
    tbody.innerHTML = "";

    const filtered = filter === "ALL"
        ? allAlerts
        : allAlerts.filter(a => a.severity === filter);

    filtered.forEach(alert => {
        const tr = document.createElement("tr");
        const isResolved = alert.status === "Resolved";
        tr.innerHTML = `
            <td>${alert.timestamp}</td>
            <td><strong>${alert.attack_type}</strong></td>
            <td><span class="sev-badge sev-${alert.severity}">${alert.severity}</span></td>
            <td><code>${alert.source_ip}</code></td>
            <td>${alert.user}</td>
            <td>${alert.description}</td>
            <td><span class="status-${alert.status}">${alert.status}</span></td>
            <td>
                <button class="btn-resolve" ${isResolved ? "disabled" : ""} onclick="resolveIncident(${alert.id})">
                    ${isResolved ? "Çözüldü" : "İncele & Kapat"}
                </button>
            </td>
        `;
        tbody.appendChild(tr);
    });
}

function renderChart() {
    const counts = {};
    allAlerts.forEach(a => {
        counts[a.attack_type] = (counts[a.attack_type] || 0) + 1;
    });

    const ctx = document.getElementById("attackChart").getContext("2d");
    if (attackChartInstance) {
        attackChartInstance.destroy();
    }

    attackChartInstance = new Chart(ctx, {
        type: "doughnut",
        data: {
            labels: Object.keys(counts),
            datasets: [{
                data: Object.values(counts),
                backgroundColor: ["#f85149", "#d29922", "#58a6ff", "#a371f7", "#3fb950"],
                borderColor: "#161b22",
                borderWidth: 2
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: {
                    position: "right",
                    labels: { color: "#c9d1d9" }
                }
            }
        }
    });
}

async function resolveIncident(id) {
    await fetch(`/api/resolve/${id}`, { method: "POST" });
    fetchDashboardData();
}

document.getElementById("severityFilter").addEventListener("change", renderTable);

document.getElementById("analyzeBtn").addEventListener("click", async () => {
    const logs = document.getElementById("rawLogInput").value.trim();
    const statusEl = document.getElementById("uploadStatus");
    if (!logs) return;

    const response = await fetch("/api/analyze-raw", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ logs })
    });
    const result = await response.json();
    statusEl.textContent = `${result.parsed_count} satır işlendi, ${result.new_alerts_count} yeni alarm üretildi!`;
    document.getElementById("rawLogInput").value = "";
    fetchDashboardData();
});

document.getElementById("resetBtn").addEventListener("click", async () => {
    await fetch("/api/reset-sample", { method: "POST" });
    document.getElementById("uploadStatus").textContent = "Örnek loglar yeniden yüklendi.";
    fetchDashboardData();
});

// Sayfa açıldığında verileri yükle
fetchDashboardData();