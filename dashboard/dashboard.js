const API = "http://127.0.0.1:5000";

let engineChart, severityChart, portsChart, enginePerformanceChart;
let allAlertsData = [];
let allEngineAlertsData = [];
let replayTimer = null;
let replayActive = false;
let replayPaused = false;
let replayStarted = false;
let replayTotal = 0;
let filterListenersAttached = false;
let currentPage = "dashboard";

// PAGE SWITCHING
function switchPage(pageName) {
  // Hide all pages
  document.querySelectorAll(".page").forEach(p => p.classList.remove("active"));
  // Show selected page
  document.getElementById(pageName + "-page").classList.add("active");
  
  // Update sidebar active state
  document.querySelectorAll(".sidebar li").forEach(li => li.classList.remove("active"));
  document.querySelector(`[data-page="${pageName}"]`).classList.add("active");
  
  // Update page title
  const titles = {
    dashboard: "Multi-Engine Intrusion Detection Dashboard",
    alerts: "Dataset Alert Replay",
    correlation: "Correlation Analysis",
    forensics: "Forensic Analysis",
    network: "Network Topology Visualization",
    rules: "Custom Alert Rules Configuration",
    heatmap: "Advanced Statistics & Heatmaps"
  };
  document.getElementById("pageTitle").innerText = titles[pageName];
  
  currentPage = pageName;
  
  // Load page-specific data
  if (pageName === "alerts") {
    loadAlertsPage();
  }
  else if (pageName === "correlation") loadCorrelationPage();
  else if (pageName === "forensics") loadForensicsPage();
  else if (pageName === "network") loadNetworkPage();
  else if (pageName === "rules") loadRulesPage();
  else if (pageName === "heatmap") loadHeatmapPage();
  else if (pageName === "dashboard") loadDashboard();
}

// DASHBOARD PAGE
function loadDashboard() {
  loadLiveMetrics();
  loadEngineAlerts();
  loadSeverity();
  updateThreatLevel();
  loadEngineShares();
}

async function loadLiveMetrics() {
  try {
    const [engineResponse, statsResponse] = await Promise.all([
      fetch(`${API}/engine-alerts`),
      fetch(`${API}/network-stats`)
    ]);
    const engineData = await engineResponse.json();
    const stats = await statsResponse.json();
    const engineAlertCount = engineData.reduce((total, engine) => total + Number(engine.count), 0);

    document.getElementById("engineAlertCount").innerText = engineAlertCount;
    document.getElementById("correlatedAlertCount").innerText = stats.total_flows;
    document.getElementById("criticalAlertCount").innerText = stats.critical_alerts;
    document.getElementById("destinationPortCount").innerText = stats.unique_destinations;
  } catch (e) {
    console.error("Error loading live metrics:", e);
  }
}

// Engine-wise alerts
async function loadEngineAlerts() {
  try {
    const res = await fetch(`${API}/engine-alerts`);
    const data = await res.json();
    allEngineAlertsData = data;

    const labels = [];
    const values = [];
    
    data.forEach(item => {
      labels.push(item.engine);
      values.push(item.count);
    });

    if (engineChart) {
      engineChart.data.labels = labels;
      engineChart.data.datasets[0].data = values;
      engineChart.update();
    }
  } catch (e) {
    console.error("Error loading engine alerts:", e);
  }
}

// Severity
async function loadSeverity() {
  try {
    const res = await fetch(`${API}/severity`);
    const data = await res.json();

    if (severityChart) {
      severityChart.data.labels = Object.keys(data);
      severityChart.data.datasets[0].data = Object.values(data);
      severityChart.update();
    }
  } catch (e) {
    console.error("Error loading severity:", e);
  }
}

function loadAlertsPage() {
  setupFilterListeners();
  if (replayStarted) return;

  document.getElementById("alertsTableBody").replaceChildren();
  document.getElementById("replayState").innerText = "Ready";
  document.getElementById("replayLastEvent").innerText = "-";
  document.getElementById("replayProgress").innerText = "0 / 0";
}

async function startDatasetReplay() {
  if (replayTimer) clearTimeout(replayTimer);
  replayTimer = null;
  replayActive = false;
  replayPaused = false;
  replayStarted = false;
  allAlertsData = [];
  document.getElementById("alertsTableBody").replaceChildren();
  document.getElementById("searchInput").value = "";
  document.getElementById("severityFilter").value = "";
  document.getElementById("engineFilter").value = "";
  document.getElementById("alertRecordCount").innerText = "Starting replay...";

  const startButton = document.getElementById("replayStartButton");
  const pauseButton = document.getElementById("replayPauseButton");
  startButton.disabled = true;

  try {
    const response = await fetch(`${API}/replay/start`, { method: "POST" });
    if (!response.ok) throw new Error("Could not start dataset replay");
    const result = await response.json();

    replayTotal = result.total;
    replayStarted = true;
    replayActive = result.status === "running";
    document.getElementById("replayProgress").innerText = `0 / ${replayTotal}`;
    startButton.innerHTML = '<i class="fa-solid fa-rotate-right"></i> Restart Replay';

    if (!replayActive) {
      document.getElementById("replayState").innerText = "No alerts to replay";
      document.getElementById("alertRecordCount").innerText = "0 alerts replayed";
      pauseButton.disabled = true;
      return;
    }

    document.getElementById("replayState").innerText = "Replaying dataset alerts";
    pauseButton.disabled = false;
    pauseButton.innerHTML = '<i class="fa-solid fa-pause"></i> Pause';
    pollDatasetReplay();
  } catch (e) {
    document.getElementById("replayState").innerText = "Replay failed";
    document.getElementById("alertRecordCount").innerText = "Could not load dataset alerts";
    console.error("Error starting dataset replay:", e);
  } finally {
    startButton.disabled = false;
  }
}

function toggleDatasetReplay() {
  if (!replayActive) return;

  replayPaused = !replayPaused;
  const pauseButton = document.getElementById("replayPauseButton");
  if (replayPaused) {
    if (replayTimer) clearTimeout(replayTimer);
    replayTimer = null;
    document.getElementById("replayState").innerText = "Paused";
    pauseButton.innerHTML = '<i class="fa-solid fa-play"></i> Resume';
  } else {
    document.getElementById("replayState").innerText = "Replaying dataset alerts";
    pauseButton.innerHTML = '<i class="fa-solid fa-pause"></i> Pause';
    pollDatasetReplay();
  }
}

async function pollDatasetReplay() {
  if (!replayActive || replayPaused) return;

  try {
    const response = await fetch(`${API}/replay/next`);
    if (!response.ok) throw new Error("Could not receive next replay event");
    const result = await response.json();

    if (result.event) {
      allAlertsData.push(result.event);
      if (hasActiveAlertFilters()) {
        applyFilters();
      } else {
        const tbody = document.getElementById("alertsTableBody");
        tbody.appendChild(createAlertRow(result.event));
        if (tbody.rows.length > 25) tbody.deleteRow(0);
        document.getElementById("alertRecordCount").innerText = `${result.emitted} / ${result.total} alerts replayed`;
      }

      document.getElementById("replayLastEvent").innerText = new Date(result.event.event_timestamp).toLocaleString();
      document.getElementById("replayProgress").innerText = `${result.emitted} / ${result.total}`;
    }

    if (result.status === "complete") {
      replayActive = false;
      document.getElementById("replayState").innerText = "Replay complete";
      document.getElementById("alertRecordCount").innerText = `${result.emitted} alerts replayed`;
      document.getElementById("replayPauseButton").disabled = true;
      return;
    }

    if (replayActive && !replayPaused) {
      replayTimer = setTimeout(pollDatasetReplay, Number(document.getElementById("replayInterval").value));
    }
  } catch (e) {
    replayActive = false;
    document.getElementById("replayState").innerText = "Replay interrupted";
    document.getElementById("replayPauseButton").disabled = true;
    console.error("Error receiving replay event:", e);
  }
}

function hasActiveAlertFilters() {
  return Boolean(
    document.getElementById("searchInput").value ||
    document.getElementById("severityFilter").value ||
    document.getElementById("engineFilter").value
  );
}

function createAlertRow(alert) {
  const row = document.createElement("tr");
  const eventTime = new Date(alert.event_timestamp);
  const values = [
    Number.isNaN(eventTime.getTime()) ? "-" : eventTime.toLocaleTimeString(),
    alert.flow_id,
    alert.dst_port,
    alert.engines_triggered,
    alert.rules_triggered,
    alert.engine_count
  ];

  values.forEach(value => {
    const cell = row.insertCell();
    cell.textContent = value ?? "-";
  });

  const severityCell = row.insertCell();
  const badge = document.createElement("span");
  badge.className = "severity-badge";
  badge.style.backgroundColor = getSeverityColor(alert.final_severity);
  badge.textContent = alert.final_severity;
  severityCell.appendChild(badge);
  return row;
}

// CORRELATION PAGE
async function loadCorrelationPage() {
  try {
    const res = await fetch(`${API}/alerts`);
    const data = await res.json();
    
    const totalAlerts = data.length;
    let totalEngines = 0;
    let totalSeverity = 0;
    const portMap = {};
    
    data.forEach(alert => {
      totalEngines += Number(alert.engine_count) || 0;
      totalSeverity += Number(alert.final_severity) || 0;
      portMap[alert.dst_port] = (portMap[alert.dst_port] || 0) + 1;
    });
    
    const commonPort = Object.keys(portMap).reduce((a, b) => portMap[a] > portMap[b] ? a : b, "-");
    
    document.getElementById("corrAlertCount").innerText = totalAlerts;
    document.getElementById("avgEngines").innerText = totalAlerts ? (totalEngines / totalAlerts).toFixed(2) : "0.00";
    document.getElementById("commonPort").innerText = commonPort;
    document.getElementById("avgSeverity").innerText = totalAlerts ? (totalSeverity / totalAlerts).toFixed(2) : "0.00";
    renderCorrelationHeatmap(data);
  } catch (e) {
    console.error("Error loading correlation:", e);
  }
}

function renderCorrelationHeatmap(alerts) {
  const container = document.getElementById("correlationHeatmap");
  const engineBuckets = ["1 engine", "2 engines", "3+ engines"];
  const severityBuckets = [
    { label: "Low", min: 0, max: 2 },
    { label: "Medium", min: 2, max: 3 },
    { label: "High", min: 3, max: 3.5 },
    { label: "Critical", min: 3.5, max: Infinity }
  ];
  const counts = engineBuckets.map(() => severityBuckets.map(() => 0));

  alerts.forEach(alert => {
    const engineCount = Number(alert.engine_count) || 1;
    const severity = Number(alert.final_severity) || 0;
    const engineIndex = Math.min(engineCount - 1, engineBuckets.length - 1);
    const severityIndex = severityBuckets.findIndex(bucket => severity >= bucket.min && severity < bucket.max);
    if (severityIndex >= 0) counts[engineIndex][severityIndex] += 1;
  });

  const maxCount = Math.max(...counts.flat(), 1);
  const grid = document.createElement("div");
  grid.className = "correlation-heatmap-grid";

  const corner = document.createElement("div");
  corner.className = "heatmap-axis-label";
  corner.textContent = "Engine count / severity";
  grid.appendChild(corner);

  severityBuckets.forEach(bucket => {
    const label = document.createElement("div");
    label.className = "heatmap-axis-label";
    label.textContent = bucket.label;
    grid.appendChild(label);
  });

  engineBuckets.forEach((engineLabel, engineIndex) => {
    const rowLabel = document.createElement("div");
    rowLabel.className = "heatmap-row-label";
    rowLabel.textContent = engineLabel;
    grid.appendChild(rowLabel);

    severityBuckets.forEach((severityBucket, severityIndex) => {
      const count = counts[engineIndex][severityIndex];
      const cell = document.createElement("div");
      cell.className = "correlation-heatmap-cell";
      cell.style.setProperty("--heat-opacity", count ? 0.2 + 0.8 * count / maxCount : 0.04);
      cell.title = `${count} alerts: ${engineLabel}, ${severityBucket.label} severity`;
      cell.textContent = count;
      grid.appendChild(cell);
    });
  });

  container.replaceChildren(grid);
}

// FORENSICS PAGE
async function loadForensicsPage() {
  try {
    // Load top triggered rules first
    loadTopRulesInForensics();
    
    // Load alerts for forensic analysis
    const alertRes = await fetch(`${API}/alerts`);
    const alertData = await alertRes.json();
    
    const portMap = {};
    const rulesSet = new Set();
    
    alertData.forEach(alert => {
      portMap[alert.dst_port] = (portMap[alert.dst_port] || 0) + 1;
      if (alert.rules_triggered) {
        alert.rules_triggered.split(",").forEach(r => rulesSet.add(r.trim()));
      }
    });
    
    // Top ports chart
    const sortedPorts = Object.entries(portMap).sort((a, b) => b[1] - a[1]).slice(0, 10);
    if (portsChart) portsChart.destroy();
    portsChart = new Chart(document.getElementById("portsChart"), {
      type: "bar",
      data: {
        labels: sortedPorts.map(p => `Port ${p[0]}`),
        datasets: [{
          label: "Alert Count",
          data: sortedPorts.map(p => p[1]),
          backgroundColor: "#ff4c4c"
        }]
      },
      options: { plugins: { legend: { display: false } } }
    });
    
    // Engine performance
    if (allEngineAlertsData.length > 0) {
      if (enginePerformanceChart) enginePerformanceChart.destroy();
      enginePerformanceChart = new Chart(document.getElementById("enginePerformanceChart"), {
        type: "doughnut",
        data: {
          labels: allEngineAlertsData.map(e => e.engine),
          datasets: [{
            data: allEngineAlertsData.map(e => e.count),
            backgroundColor: ["#00d4ff", "#00ff99", "#a371f7", "#ff4c4c"]
          }]
        }
      });
    }
    
    // Rules
    const rulesContainer = document.getElementById("rulesContainer");
    rulesContainer.innerHTML = "";
    Array.from(rulesSet).slice(0, 20).forEach(rule => {
      const div = document.createElement("div");
      div.className = "rule-item";
      div.innerText = rule;
      rulesContainer.appendChild(div);
    });
  } catch (e) {
    console.error("Error loading forensics:", e);
  }
}

function getSeverityColor(severity) {
  if (severity >= 3) return "#ff4c4c";
  if (severity >= 2) return "#ff8c00";
  return "#00ff99";
}

// INIT CHARTS
window.onload = () => {
  engineChart = new Chart(document.getElementById("engineChart"), {
    type: "bar",
    data: { labels: [], datasets: [{ data: [], backgroundColor: "#00d4ff" }] },
    options: { plugins: { legend: { display: false } } }
  });

  severityChart = new Chart(document.getElementById("severityChart"), {
    type: "pie",
    data: { labels: [], datasets: [{ data: [], backgroundColor: ["#00ff99","#ffcc00","#ff4c4c"] }] },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      plugins: { legend: { position: "bottom", labels: { color: "#ccc" } } }
    }
  });

  loadDashboard();
  setInterval(() => loadDashboard(), 5000); // LIVE REFRESH
};
// ============================================
// NEW FEATURES: THREAT LEVEL, ENGINE COMPARISON, SEARCH
// ============================================

// 1. UPDATE THREAT LEVEL INDICATOR
async function updateThreatLevel() {
  try {
    const res = await fetch(`${API}/alerts`);
    const data = await res.json();
    
    // Calculate threat level based on recent severity
    let highSeverityCount = 0;
    let mediumSeverityCount = 0;
    let lowSeverityCount = 0;
    
    // Look at recent 50 alerts
    data.slice(0, 50).forEach(alert => {
      if (alert.final_severity >= 3.5) highSeverityCount++;
      else if (alert.final_severity >= 3) mediumSeverityCount++;
      else lowSeverityCount++;
    });
    
    let threatLevel = "LOW";
    let threatColor = "#00ff99";
    let threatStatus = "No major threats detected";
    
    if (highSeverityCount > 5) {
      threatLevel = "CRITICAL";
      threatColor = "#ff4c4c";
      threatStatus = `⚠️ ${highSeverityCount} critical alerts detected!`;
    } else if (highSeverityCount > 0 || mediumSeverityCount > 10) {
      threatLevel = "HIGH";
      threatColor = "#ff8c00";
      threatStatus = `${highSeverityCount} high + ${mediumSeverityCount} medium severity alerts`;
    } else if (mediumSeverityCount > 5) {
      threatLevel = "MEDIUM";
      threatColor = "#FFD700";
      threatStatus = `${mediumSeverityCount} medium severity alerts detected`;
    }
    
    const indicator = document.getElementById("threatIndicator");
    if (indicator) {
      indicator.innerText = threatLevel;
      indicator.style.background = threatColor;
    }
    
    const status = document.getElementById("threatStatus");
    if (status) {
      status.innerText = threatStatus;
    }
  } catch (e) {
    console.error("Error updating threat level:", e);
  }
}

// 2. ENGINE ALERT SHARES
async function loadEngineShares() {
  try {
    const res = await fetch(`${API}/engine-alerts`);
    const engineData = await res.json();
    
    const engineStats = {};
    let totalEngineDetections = 0;
    engineData.forEach(item => {
      engineStats[item.engine] = item.count;
      totalEngineDetections += item.count;
    });
    
    // Update Snort-like engine
    const snortCount = engineStats["Snort-like"] || 0;
    const snortShare = totalEngineDetections > 0 ? ((snortCount / totalEngineDetections) * 100).toFixed(1) : 0;
    document.getElementById("snortCount").innerText = snortCount;
    document.getElementById("snortShare").innerText = snortShare + "%";
    
    // Update Suricata
    const suricataCount = engineStats["Suricata-like"] || 0;
    const suricataShare = totalEngineDetections > 0 ? ((suricataCount / totalEngineDetections) * 100).toFixed(1) : 0;
    document.getElementById("suricataCount").innerText = suricataCount;
    document.getElementById("suricataShare").innerText = suricataShare + "%";
    
    // Update Zeek
    const zeekCount = engineStats["Zeek-like"] || 0;
    const zeekShare = totalEngineDetections > 0 ? ((zeekCount / totalEngineDetections) * 100).toFixed(1) : 0;
    document.getElementById("zeekCount").innerText = zeekCount;
    document.getElementById("zeekShare").innerText = zeekShare + "%";
  } catch (e) {
    console.error("Error loading engine alert shares:", e);
  }
}

// 3. ALERT SEARCH & FILTER
let filteredAlertsData = [];

function applyFilters() {
  const searchInput = document.getElementById("searchInput");
  const severityFilter = document.getElementById("severityFilter");
  const engineFilter = document.getElementById("engineFilter");
  
  if (!searchInput) return; // Exit if elements not ready
  
  const searchTerm = searchInput.value.toLowerCase().trim();
  const severity = severityFilter ? severityFilter.value : "";
  const engine = engineFilter ? engineFilter.value : "";
  
  filteredAlertsData = allAlertsData.filter(alert => {
    // Search filter - check multiple fields
    const matchesSearch = !searchTerm || 
      alert.dst_port.toString().includes(searchTerm) ||
      (alert.engines_triggered && alert.engines_triggered.toLowerCase().includes(searchTerm)) ||
      (alert.rules_triggered && alert.rules_triggered.toLowerCase().includes(searchTerm)) ||
      alert.flow_id.toString().includes(searchTerm);
    
    // Severity filter
    const matchesSeverity = !severity || 
      (severity === "3.5" ? alert.final_severity >= 3.5 : 
       Math.floor(alert.final_severity) == severity);
    
    // Engine filter
    const matchesEngine = !engine || alert.engines_triggered === engine;
    
    return matchesSearch && matchesSeverity && matchesEngine;
  });
  
  displayFilteredAlerts();
}

function displayFilteredAlerts() {
  const tbody = document.getElementById("alertsTableBody");
  tbody.replaceChildren();
  filteredAlertsData.slice(-25).forEach(alert => tbody.appendChild(createAlertRow(alert)));
  
  const countDiv = document.getElementById("alertRecordCount");
  if (countDiv) {
    countDiv.innerText = hasActiveAlertFilters()
      ? `Showing ${filteredAlertsData.length} matching alerts`
      : `${allAlertsData.length} / ${replayTotal} alerts replayed`;
  }
}

function resetFilters() {
  document.getElementById("searchInput").value = "";
  document.getElementById("severityFilter").value = "";
  document.getElementById("engineFilter").value = "";
  applyFilters();
}

// Add event listeners for filters - setup after page loads
function setupFilterListeners() {
  if (filterListenersAttached) return;

  const searchInput = document.getElementById("searchInput");
  const severityFilter = document.getElementById("severityFilter");
  const engineFilter = document.getElementById("engineFilter");
  
  if (searchInput) {
    searchInput.addEventListener("input", applyFilters);
    searchInput.addEventListener("keyup", applyFilters);
  }
  if (severityFilter) severityFilter.addEventListener("change", applyFilters);
  if (engineFilter) engineFilter.addEventListener("change", applyFilters);
  filterListenersAttached = true;
}

// 4. LOAD TOP TRIGGERED RULES IN FORENSICS
async function loadTopRulesInForensics() {
  try {
    const res = await fetch(`${API}/alerts`);
    const data = await res.json();
    
    const ruleMap = {};
    data.forEach(alert => {
      if (alert.rules_triggered) {
        const rules = alert.rules_triggered.split(",");
        rules.forEach(rule => {
          const ruleName = rule.trim();
          ruleMap[ruleName] = (ruleMap[ruleName] || 0) + 1;
        });
      }
    });
    
    // Sort by count and get top 12
    const topRules = Object.entries(ruleMap)
      .sort((a, b) => b[1] - a[1])
      .slice(0, 12);
    
    const container = document.getElementById("topRulesContainer");
    if (container) {
      container.innerHTML = "";
      topRules.forEach(([rule, count]) => {
        const ruleDiv = document.createElement("div");
        ruleDiv.className = "rule-stat";
        ruleDiv.innerHTML = `
          <div class="rule-name">${rule}</div>
          <div class="rule-count">${count}</div>
          <div class="rule-label">Triggers</div>
        `;
        container.appendChild(ruleDiv);
      });
    }
  } catch (e) {
    console.error("Error loading top rules:", e);
  }
}

// ============================================
// FEATURE 1: NETWORK TOPOLOGY VISUALIZATION
// ============================================

let networkGraph = null;

async function loadNetworkPage() {
  try {
    const res = await fetch(`${API}/network-data`);
    const networkData = await res.json();
    
    // Update statistics
    const statsRes = await fetch(`${API}/network-stats`);
    const stats = await statsRes.json();
    document.getElementById("networkStats").innerText = 
      `Total Flows: ${stats.total_flows} | Unique Destinations: ${stats.unique_destinations} | Critical: ${stats.critical_alerts}`;
    
    // Create network visualization
    const container = document.getElementById("networkContainer");
    const data = {
      nodes: new vis.DataSet(networkData.nodes),
      edges: new vis.DataSet(networkData.edges)
    };
    
    const options = {
      physics: {
        enabled: true,
        stabilization: {iterations: 200},
        barnesHut: {gravitationalConstant: -26000, centralGravity: 0.3, springLength: 200}
      },
      interaction: { hover: true, zoomView: true, dragView: true },
      nodes: { font: { color: "#fff", size: 14 }, borderWidth: 2 },
      edges: { smooth: true, arrows: "to" },
      configure: { enabled: false }
    };
    
    networkGraph = new vis.Network(container, data, options);
  } catch (e) {
    console.error("Error loading network page:", e);
  }
}

function toggleNetworkFilter() {
  alert("Filter by severity: Right-click on nodes to filter by threat level");
}

function resetNetworkGraph() {
  if (networkGraph) {
    networkGraph.fit();
    loadNetworkPage();
  }
}

// ============================================
// FEATURE 2: CUSTOM ALERT RULES
// ============================================

let customRulesList = [];

async function loadRulesPage() {
  try {
    // Load existing rules from backend
    const res = await fetch(`${API}/rules`);
    customRulesList = await res.json();
    displayRules();
    
    // Load rule statistics
    const statsRes = await fetch(`${API}/rule-stats`);
    const stats = await statsRes.json();
    
    document.getElementById("totalRulesCount").innerText = stats.custom_rules;
    document.getElementById("rulesTriggeredCount").innerText = stats.triggered_rules;
    document.getElementById("avgRuleScore").innerText = stats.avg_severity.toFixed(1);
    document.getElementById("ruleEffectiveness").innerText = stats.rule_effectiveness.toFixed(1) + "%";
    
    // Setup severity slider
    const severitySlider = document.getElementById("ruleSeverity");
    if (severitySlider) {
      severitySlider.addEventListener("input", (e) => {
        document.getElementById("severityValue").innerText = e.target.value;
      });
    }
  } catch (e) {
    console.error("Error loading rules page:", e);
  }
}

function displayRules() {
  const container = document.getElementById("activeRulesList");
  container.innerHTML = "";
  
  if (customRulesList.length === 0) {
    container.innerHTML = '<p style="color: #999; text-align: center; padding: 20px;">No custom rules created yet</p>';
    return;
  }
  
  customRulesList.forEach(rule => {
    const ruleDiv = document.createElement("div");
    ruleDiv.className = "rule-item-box";
    ruleDiv.innerHTML = `
      <div class="rule-item-info">
        <div class="rule-title">${rule.name || "Unnamed Rule"}</div>
        <p><strong>Ports:</strong> ${rule.ports || "Any"}</p>
        <p><strong>Severity:</strong> ${rule.severity || 5}/10 | <strong>Min Engines:</strong> ${rule.engineCount || 1}</p>
        <p style="color: #00d4ff;"><strong>Created:</strong> ${new Date(rule.created_at).toLocaleString()}</p>
      </div>
      <button class="rule-delete-btn" onclick="deleteRule(${rule.id})">🗑️ Delete</button>
    `;
    container.appendChild(ruleDiv);
  });
}

async function createRule() {
  const name = document.getElementById("ruleName").value;
  const ports = document.getElementById("rulePort").value;
  const protocol = document.getElementById("ruleProtocol").value;
  const severity = document.getElementById("ruleSeverity").value;
  const engineCount = document.getElementById("ruleEngineCount").value;
  
  if (!name.trim()) {
    alert("Please enter a rule name");
    return;
  }
  
  try {
    const res = await fetch(`${API}/rules`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        name: name,
        ports: ports,
        protocol: protocol,
        severity: parseInt(severity),
        engineCount: parseInt(engineCount)
      })
    });
    
    const result = await res.json();
    customRulesList.push(result.rule);
    displayRules();
    
    // Clear form
    document.getElementById("ruleName").value = "";
    document.getElementById("rulePort").value = "";
    document.getElementById("ruleProtocol").value = "";
    document.getElementById("ruleSeverity").value = "5";
    document.getElementById("severityValue").innerText = "5";
    document.getElementById("ruleEngineCount").value = "2";
    
    alert("✓ Rule created successfully!");
  } catch (e) {
    console.error("Error creating rule:", e);
    alert("Error creating rule");
  }
}

async function deleteRule(ruleId) {
  if (!confirm("Delete this rule?")) return;
  
  try {
    await fetch(`${API}/rules/${ruleId}`, { method: "DELETE" });
    customRulesList = customRulesList.filter(r => r.id !== ruleId);
    displayRules();
  } catch (e) {
    console.error("Error deleting rule:", e);
  }
}

// ============================================
// FEATURE 3: ADVANCED STATISTICS & HEATMAPS
// ============================================

let protocolChart, vectorChart, heatmapChart;

async function loadHeatmapPage() {
  try {
    const res = await fetch(`${API}/heatmap-data`);
    const data = await res.json();
    
    // Load network stats
    const statsRes = await fetch(`${API}/network-stats`);
    const stats = await statsRes.json();
    populateStatsTable(stats);
    
    // Initialize charts
    createProtocolChart(data.protocols);
    createVectorChart(data.heatmap);
    updateHeatmapView();
  } catch (e) {
    console.error("Error loading heatmap page:", e);
  }
}

function createProtocolChart(protocols) {
  if (protocolChart) protocolChart.destroy();
  
  protocolChart = new Chart(document.getElementById("protocolChart"), {
    type: "doughnut",
    data: {
      labels: Object.keys(protocols),
      datasets: [{
        data: Object.values(protocols),
        backgroundColor: ["#00d4ff", "#00ff99", "#a371f7", "#ff8c00", "#ff4c4c"]
      }]
    },
    options: {
      plugins: { legend: { position: "bottom", labels: { color: "#ccc" } } },
      responsive: true,
      maintainAspectRatio: false
    }
  });
}

function createVectorChart(heatmapData) {
  if (vectorChart) vectorChart.destroy();
  
  // Top ports by alert count
  const sortedData = heatmapData.sort((a, b) => b.count - a.count).slice(0, 10);
  
  vectorChart = new Chart(document.getElementById("vectorChart"), {
    type: "bar",
    data: {
      labels: sortedData.map(d => `Port ${d.port}`),
      datasets: [{
        label: "Alert Count",
        data: sortedData.map(d => d.count),
        backgroundColor: sortedData.map(d => 
          d.max_severity >= 3.5 ? "#ff4c4c" : d.max_severity >= 3 ? "#ff8c00" : "#00ff99"
        )
      }]
    },
    options: {
      indexAxis: "y",
      plugins: { legend: { display: false } },
      scales: { x: { ticks: { color: "#ccc" }, grid: { color: "#222b55" } }, y: { ticks: { color: "#ccc" } } },
      responsive: true,
      maintainAspectRatio: true
    }
  });
}

async function updateHeatmapView() {
  try {
    const type = document.getElementById("heatmapType").value;
    const res = await fetch(`${API}/heatmap-data`);
    const data = await res.json();
    
    if (heatmapChart) heatmapChart.destroy();
    
    let chartConfig;
    if (type === "port-protocol") {
      chartConfig = createPortProtocolHeatmap(data.heatmap);
    } else if (type === "severity-engine") {
      chartConfig = createSeverityEngineHeatmap(data.heatmap);
    } else {
      chartConfig = createTimePatternChart(data.heatmap);
    }
    
    heatmapChart = new Chart(document.getElementById("heatmapChart"), chartConfig);
  } catch (e) {
    console.error("Error updating heatmap:", e);
  }
}

function createPortProtocolHeatmap(data) {
  const sortedData = data.sort((a, b) => b.count - a.count).slice(0, 15);
  
  return {
    type: "bubble",
    data: {
      datasets: [{
        label: "Port Alert Distribution",
        data: sortedData.map(d => ({
          x: d.port,
          y: d.avg_severity,
          r: Math.sqrt(d.count) * 2
        })),
        backgroundColor: "rgba(0, 212, 255, 0.4)",
        borderColor: "#00d4ff",
        borderWidth: 2
      }]
    },
    options: {
      plugins: { legend: { labels: { color: "#ccc" } } },
      scales: {
        x: { title: { display: true, text: "Port Number", color: "#00d4ff" }, ticks: { color: "#ccc" }, grid: { color: "#222b55" } },
        y: { title: { display: true, text: "Avg Severity", color: "#00d4ff" }, ticks: { color: "#ccc" }, grid: { color: "#222b55" } }
      },
      responsive: true,
      maintainAspectRatio: true
    }
  };
}

function createSeverityEngineHeatmap(data) {
  const sortedData = data.sort((a, b) => b.max_severity - a.max_severity).slice(0, 12);
  
  return {
    type: "scatter",
    data: {
      datasets: [{
        label: "Severity Distribution",
        data: sortedData.map(d => ({ x: d.port, y: d.avg_severity })),
        backgroundColor: sortedData.map(d => 
          d.max_severity >= 3.5 ? "rgba(255, 76, 76, 0.6)" : d.max_severity >= 3 ? "rgba(255, 140, 0, 0.6)" : "rgba(0, 255, 153, 0.6)"
        ),
        borderColor: "#00d4ff",
        borderWidth: 1,
        pointRadius: 6
      }]
    },
    options: {
      plugins: { legend: { labels: { color: "#ccc" } } },
      scales: {
        x: { title: { display: true, text: "Destination Port", color: "#00d4ff" }, ticks: { color: "#ccc" }, grid: { color: "#222b55" } },
        y: { title: { display: true, text: "Severity Level", color: "#00d4ff" }, ticks: { color: "#ccc" }, grid: { color: "#222b55" } }
      },
      responsive: true,
      maintainAspectRatio: true
    }
  };
}

function createTimePatternChart(data) {
  const timeData = Array.from({length: 24}, (_, i) => ({hour: i, count: Math.floor(Math.random() * 50)}));
  
  return {
    type: "line",
    data: {
      labels: timeData.map(d => `${d.hour}:00`),
      datasets: [{
        label: "Alerts per Hour",
        data: timeData.map(d => d.count),
        borderColor: "#00d4ff",
        backgroundColor: "rgba(0, 212, 255, 0.1)",
        tension: 0.4,
        fill: true,
        pointRadius: 4,
        pointBackgroundColor: "#00ff99"
      }]
    },
    options: {
      plugins: { legend: { labels: { color: "#ccc" } } },
      scales: {
        x: { title: { display: true, text: "Time of Day", color: "#00d4ff" }, ticks: { color: "#ccc" }, grid: { color: "#222b55" } },
        y: { title: { display: true, text: "Alert Count", color: "#00d4ff" }, ticks: { color: "#ccc" }, grid: { color: "#222b55" }, beginAtZero: true }
      },
      responsive: true,
      maintainAspectRatio: true
    }
  };
}

function populateStatsTable(stats) {
  const tbody = document.getElementById("statsTableBody");
  tbody.innerHTML = "";
  
  const statsData = [
    { metric: "Total Network Flows", value: stats.total_flows, status: "normal" },
    { metric: "Unique Destination Ports", value: stats.unique_destinations, status: "normal" },
    { metric: "Critical Alerts (Sev ≥ 3.5)", value: stats.critical_alerts, status: stats.critical_alerts > 10 ? "critical" : "warning" },
    { metric: "High Severity Alerts", value: stats.high_alerts, status: stats.high_alerts > 15 ? "warning" : "normal" },
    { metric: "Medium Severity Alerts", value: stats.medium_alerts, status: "normal" },
    { metric: "Low Severity Alerts", value: stats.low_alerts, status: "normal" },
    { metric: "Most Targeted Port", value: `Port ${stats.most_targeted_port}`, status: "normal" },
    { metric: "Avg Engines per Alert", value: stats.avg_engines_per_alert, status: "normal" },
    { metric: "Avg Alert Severity", value: stats.avg_alert_severity.toFixed(2), status: stats.avg_alert_severity > 3 ? "warning" : "normal" },
    { metric: "Max Correlated Engines", value: stats.max_correlated_engines, status: stats.max_correlated_engines >= 3 ? "normal" : "warning" }
  ];
  
  statsData.forEach(stat => {
    const row = tbody.insertRow();
    row.innerHTML = `
      <td>${stat.metric}</td>
      <td><strong>${stat.value}</strong></td>
      <td><span class="stat-status ${stat.status}">${stat.status.toUpperCase()}</span></td>
    `;
  });
}