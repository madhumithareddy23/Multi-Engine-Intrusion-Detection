(function () {
'use strict';

// ==================== CONFIGURATION ====================

const API = '/api/v2';

const $ = id => document.getElementById(id);

const ENGINES = [
    'Snort-like',
    'Suricata-like',
    'Zeek-like'
];

const LEVELS = [
    'CRITICAL',
    'HIGH',
    'MEDIUM',
    'LOW'
];

const COLORS = {
    'Snort-like': '#ff647c',
    'Suricata-like': '#f5ad57',
    'Zeek-like': '#609dff',
    CRITICAL: '#ff647c',
    HIGH: '#f5ad57',
    MEDIUM: '#f5d66d',
    LOW: '#38d9a9',
    cyan: '#00d4ff',
    purple: '#a78bfa',
    green: '#38d9a9',
    blue: '#609dff',
    red: '#ff647c'
};

const FEATURES = [
    'Destination Port',
    'Flow Duration',
    'Total Fwd Packets',
    'Total Length of Fwd Packets',
    'Flow Bytes/s',
    'Flow Packets/s',
    'Flow IAT Mean',
    'Flow IAT Std',
    'Total Backward Packets',
    'Total Length of Bwd Packets',
    'Fwd Packet Length Max',
    'Bwd Packet Length Max',
    'FIN Flag Count',
    'SYN Flag Count',
    'RST Flag Count',
    'PSH Flag Count',
    'ACK Flag Count',
    'act_data_pkt_fwd'
];

const PAGE_NAMES = {
    dashboard: 'Detection overview',
    alerts: 'Alert investigation',
    correlation: 'Alert correlation',
    forensics: 'Forensic analysis',
    network: 'Flow relationship graph',
    rules: 'Custom alert rules',
    heatmap: 'Statistics & heatmaps',
    evaluation: 'Performance evaluation',
    datasets: 'Dataset upload & run history'
};


// ==================== APPLICATION STATE ====================

const state = {
    page: 'dashboard',
    runs: [],
    runId: null,
    evaluation: null,

    alerts: {
        raw: [],
        correlated: [],
        prioritized: []
    },

    loadToken: 0,
    runListToken: 0,
    alertPage: 0,

    ruleList: [],
    editRule: null,
    ruleToken: 0,
    ruleListToken: 0,

    replayTimer: null,
    replayIndex: 0,
    replayState: 'Ready',

    filtered: [],
    graphRows: []
};


// ==================== UTILITY FUNCTIONS ====================

const esc = v => String(v ?? '—').replace(
    /[&<>"']/g,
    c => ({
        '&': '&amp;',
        '<': '&lt;',
        '>': '&gt;',
        '"': '&quot;',
        "'": '&#39;'
    }[c])
);

const finite = v =>
    v !== null &&
    v !== undefined &&
    v !== '' &&
    Number.isFinite(Number(v));

const number = (v, digits = 0) =>
    finite(v)
        ? Number(v).toLocaleString('en-US', {
            minimumFractionDigits: digits,
            maximumFractionDigits: digits
        })
        : '—';

const percent = v =>
    finite(v) ? `${number(v, 2)}%` : '—';

const metric = v =>
    finite(v) ? percent(Number(v) * 100) : '—';

const displayDate = v =>
    v && !Number.isNaN(new Date(v).getTime())
        ? new Date(v).toLocaleString()
        : '—';

const list = v =>
    Array.isArray(v)
        ? v.map(String)
        : String(v ?? '')
            .split(/[,;|]/)
            .map(x => x.trim())
            .filter(Boolean);

const enginesOf = a =>
    list(a.engines_triggered ?? a.engine);

const rulesOf = a =>
    list(a.rules_triggered ?? a.rule);

const score = a =>
    a.final_severity ?? a.severity;

const severity = a =>
    LEVELS.includes(String(a.severity_level ?? '').toUpperCase())
        ? String(a.severity_level).toUpperCase()
        : !finite(score(a))
        ? 'UNKNOWN'
        : Number(score(a)) >= 3.5
        ? 'CRITICAL'
        : Number(score(a)) >= 3
        ? 'HIGH'
        : Number(score(a)) >= 2
        ? 'MEDIUM'
        : 'LOW';

const summary = () =>
    state.evaluation?.summary ?? {};

const metrics = () =>
    Array.isArray(state.evaluation?.metrics)
        ? state.evaluation.metrics
        : [];

const proposed = () =>
    metrics().find(m => m.System === 'Proposed System');

const baseline = () =>
    metrics().find(m => m.System === 'Uncorrelated Engine Union');

const empty = msg =>
    `<div class="empty">${esc(msg)}</div>`;


// ==================== NOTIFICATIONS ====================

function notify(msg = '') {
    $('notice').textContent = msg;
    $('notice').hidden = !msg;
}

function error(msg = '') {
    $('loadError').textContent = msg;
    $('loadError').hidden = !msg;
}

function connection(ok, msg) {
    $('apiStatus').textContent = msg;
    $('apiStatus').className = `pill ${ok ? '' : 'error'}`;

    $('sideStatus').textContent = msg;
    $('sideDot').className = `dot ${ok ? 'online' : 'offline'}`;
}


// ==================== REST API INTEGRATION ====================

async function request(path, opts = {}) {

    let res;

    try {
        res = await fetch(API + path, {
            cache: 'no-store',
            ...opts
        });

    } catch (e) {
        throw new Error(
            'Cannot reach the Flask API. Check that backend/app.py is running.'
        );
    }

    let data;

    try {
        data = await res.json();

    } catch (e) {
        throw new Error(
            `Expected JSON but received another response (HTTP ${res.status}). Check backend routes.`
        );
    }

    if (!res.ok || data?.status === 'error') {

        throw new Error(
            typeof data?.error === 'string'
                ? data.error
                : typeof data?.message === 'string'
                ? data.message
                : `Request failed (HTTP ${res.status})`
        );
    }

    return data;
}

function route(path, id = state.runId) {

    return `${path}${path.includes('?') ? '&' : '?'}run_id=${encodeURIComponent(id)}`;
}


// ==================== TABLE COMPONENT ====================

function table(headers, rows, highlight = -1) {

    return `
        <div class="table-wrap">
            <table>

                <thead>
                    <tr>
                        ${headers.map(h =>
                            `<th scope="col">${esc(h)}</th>`
                        ).join('')}
                    </tr>
                </thead>

                <tbody>
                    ${rows.map((r, i) => `
                        <tr${i === highlight ? ' class="highlight"' : ''}>
                            ${r.map(c => `<td>${c}</td>`).join('')}
                        </tr>
                    `).join('')}
                </tbody>

            </table>
        </div>
    `;
}

function badge(a) {

    const level = severity(a);

    return `
        <span class="severity"
              style="--accent:${COLORS[level] ?? '#9baac2'}">

            ${esc(level)}

            ${finite(score(a))
                ? ' · ' + number(score(a), 1)
                : ''}

        </span>
    `;
}


// ==================== KPI COMPONENT ====================

function kpis(id, items) {

    $(id).innerHTML = items.map(
        ({ label, value, note, color }) => `

        <div class="kpi"
             style="--accent:${COLORS[color] ?? COLORS.cyan}">

            <div class="label">${esc(label)}</div>

            <strong>${esc(value)}</strong>

            <small>${esc(note ?? '')}</small>

        </div>

    `).join('');
}

function mini(id, items) {

    $(id).innerHTML = items.map(([label, value]) => `

        <div class="mini">
            <span>${esc(label)}</span>
            <strong>${esc(value)}</strong>
        </div>

    `).join('');
}


// ==================== BAR CHART COMPONENT ====================


// IDS-SOC visual analytics v2.3
function columnChart(id, groups, {
    max = null, format = number, axisFormat = number, series = []
} = {}) {
    const el = $(id);
    if (!groups.length) {
        el.innerHTML = empty('No records in this run.');
        return;
    }
    const values = groups.flatMap(g => g.values)
        .filter(v => finite(v.value)).map(v => Number(v.value));
    if (!values.length) {
        el.innerHTML = empty('No numeric data available.');
        return;
    }
    const peak = Math.max(0, ...values);
    const stepBase = Math.max(1, peak / 4);
    const power = Math.pow(10, Math.floor(Math.log10(stepBase)));
    const step = [1, 2, 2.5, 5, 10]
        .map(n => n * power).find(n => n >= stepBase);
    const limit = max ?? Math.max(4, Math.ceil(step) * 4);
    const ticks = [0, 1, 2, 3, 4].map(i => i * limit / 4);
    const seriesCount = Math.max(1, ...groups.map(g => g.values.length));
    const width = Math.max(280, groups.length * (seriesCount === 1 ? 52 : seriesCount * 58 + 18) + 46);
    const chartLegend = series.length
        ? '<div class="legend">' + series.map(s =>
            `<span class="legend-item"><span class="swatch" style="--accent:${COLORS[s.color] ?? s.color}"></span>${esc(s.label)}</span>`
          ).join('') + '</div>' : '';
    const axis = ticks.map(t =>
        `<span style="bottom:${t / limit * 100}%">${esc(axisFormat(t))}</span>`
    ).join('');
    const lines = ticks.map(t =>
        `<div style="bottom:${t / limit * 100}%"></div>`
    ).join('');
    const barsHtml = groups.map(g =>
        `<div class="soc-column-group">${g.values.map(v => {
            const value = finite(v.value) ? Number(v.value) : null;
            const h = value === null ? 0 : Math.max(0, Math.min(100, value / limit * 100));
            const caption = value === null ? '—' : format(value);
            const label = [g.label, v.label, caption].filter(Boolean).join(' · ');
            return `<div class="soc-column-slot" title="${esc(label)}">
                <div class="soc-column-fill" style="height:${h}%;--bar-color:${COLORS[v.color] ?? v.color ?? COLORS.cyan}"></div>
                <span class="soc-column-value" style="bottom:${h}%">${esc(caption)}</span>
            </div>`;
        }).join('')}</div>`
    ).join('');
    const labels = groups.map(g => `<div>${esc(g.label)}</div>`).join('');
    el.innerHTML = chartLegend + `<div class="soc-chart-scroll">
        <div class="soc-column-chart" style="min-width:${width}px">
            <div class="soc-axis">${axis}</div>
            <div class="soc-chart-body">
                <div class="soc-column-plot">
                    <div class="soc-chart-lines">${lines}</div>
                    <div class="soc-column-groups">${barsHtml}</div>
                </div>
                <div class="soc-column-labels">${labels}</div>
            </div>
        </div>
    </div>`;
}

function severityStackedBars(id, rows) {
    const el = $(id);
    if (!rows.length) {
        el.innerHTML = empty('No correlated flow records.');
        return;
    }
    const levels = [...LEVELS, ...(rows.some(a => severity(a) === 'UNKNOWN') ? ['UNKNOWN'] : [])];
    const groups = ENGINES.map(e => {
        const flows = rows.filter(a => enginesOf(a).includes(e));
        return {name:e, total:flows.length, by:counts(flows,severity)};
    });
    const limit = Math.max(1, ...groups.map(g => g.total));
    const key = levels.map(l =>
        `<span class="legend-item"><span class="swatch" style="--accent:${COLORS[l] ?? '#8392ac'}"></span>${esc(l)}</span>`
    ).join('');
    el.innerHTML = '<div class="legend">' + key + '</div>' +
        '<div class="soc-stacks">' + groups.map(g => {
            const details = levels.map(l => l + ': ' + (g.by.get(l) || 0)).join(' · ');
            return `<div class="soc-stack-row">
                <div class="bar-top"><strong>${esc(g.name)}</strong><strong>${number(g.total)}</strong></div>
                <div class="soc-stack-track" title="${esc(details)}">
                    ${levels.map(l => {
                        const n = g.by.get(l) || 0;
                        return n ? `<span style="width:${n / limit * 100}%;background:${COLORS[l] ?? '#8392ac'}" title="${esc(l)}: ${number(n)}">${n / limit >= 0.1 ? number(n) : ''}</span>` : '';
                    }).join('')}
                </div>
                <p class="soc-stack-detail">${esc(details)}</p>
            </div>`;
        }).join('') + '</div>';
}

function bars(id, items, {
    max = null,
    format = number
} = {}) {

    const el = typeof id === 'string' ? $(id) : id;

    if (!items.length) {
        el.innerHTML = empty('No records in this run.');
        return;
    }

    const topValue =
        max ?? Math.max(1, ...items.map(i => Number(i.value) || 0));

    el.innerHTML = `

        <div class="bar-list">

            ${items.map(i => {

                const n = finite(i.value)
                    ? Number(i.value)
                    : null;

                const width = n === null
                    ? 0
                    : Math.min(100, Math.max(0, n / topValue * 100));

                return `

                    <div>

                        <div class="bar-top">

                            <span>${esc(i.label)}</span>

                            <strong>
                                ${esc(n === null ? '—' : format(n))}
                            </strong>

                        </div>

                        <div class="bar-track">

                            <div class="bar-fill"
                                 style="
                                    --accent:${COLORS[i.color] ?? i.color ?? COLORS.cyan};
                                    width:${width}%;
                                 ">
                            </div>

                        </div>

                    </div>
                `;

            }).join('')}

        </div>
    `;
}


// ==================== DATA AGGREGATION ====================

function counts(rows, key) {

    const map = new Map();

    for (const row of rows) {

        const val = key(row);

        if (val === null || val === undefined || val === '') {
            continue;
        }

        const name = String(val);

        map.set(name, (map.get(name) || 0) + 1);
    }

    return map;
}

function top(map, n = Infinity) {

    return [...map.entries()]
        .sort((a, b) =>
            b[1] - a[1] || a[0].localeCompare(b[0])
        )
        .slice(0, n);
}

function barItems(map, n, color) {

    return top(map, n).map(([label, value]) => ({
        label,
        value,
        color
    }));
}

function legend(levels = LEVELS) {

    return levels.map(l => `

        <span class="legend-item">

            <span class="swatch"
                  style="--accent:${COLORS[l]}">
            </span>

            ${esc(l)}

        </span>

    `).join('');
}


// ==================== DONUT CHART ====================

function donut(id, rows) {

    const by = counts(rows, severity);

    const names = [
        ...LEVELS,
        ...(by.has('UNKNOWN') ? ['UNKNOWN'] : [])
    ];

    const total = rows.length;

    let start = 0;

    const segments = names
        .filter(n => by.get(n))
        .map(n => {

            const end = start + by.get(n) / total * 100;

            const seg =
                `${COLORS[n] ?? '#8392ac'} ${start}% ${end}%`;

            start = end;

            return seg;
        });

    $(id).innerHTML = `

        <div class="donut"
             style="background:${total
                ? `conic-gradient(${segments.join(',')})`
                : '#29344b'}">

            <div class="donut-center">
                <strong>${number(total)}</strong>
                <small>Correlated flows</small>
            </div>

        </div>

        <div class="legend">

            ${names.map(n => `

                <span class="legend-item">

                    <span class="swatch"
                          style="--accent:${COLORS[n] ?? '#8392ac'}">
                    </span>

                    ${esc(n)}

                    <b>${number(by.get(n) || 0)}</b>

                </span>

            `).join('')}

        </div>
    `;
}


// ==================== ALERT TABLE ====================

function alertTable(rows, {
    raw = false,
    evidence = false,
    sequence = false
} = {}) {

    if (!rows.length) {
        return empty('No matching alerts.');
    }

    const headers = [
        ...(sequence ? ['Replay #'] : []),
        'Flow ID',
        'Destination port',
        raw ? 'Engine' : 'Engines',
        raw ? 'Rule' : 'Triggered rules',
        ...(raw ? [] : ['Engine count']),
        'Severity',
        ...(evidence ? ['Evidence'] : [])
    ];

    return table(
        headers,

        rows.map(a => [

            ...(sequence ? [number(a._sequence)] : []),

            `<span class="muted-code">${esc(a.flow_id)}</span>`,

            esc(a.dst_port),

            esc(enginesOf(a).join(', ')),

            esc(rulesOf(a).join(', ')),

            ...(raw ? [] : [number(a.engine_count)]),

            badge(a),

            ...(evidence ? [esc(a.evidence)] : [])

        ])
    );
}

function selectOptions(el, items, allLabel = null) {

    el.innerHTML =

        (allLabel === null
            ? ''
            : `<option value="">${esc(allLabel)}</option>`)

        +

        items.map(i => `
            <option value="${esc(i.value)}">
                ${esc(i.label)}
            </option>
        `).join('');
}


// ==================== SIDEBAR NAVIGATION ====================

function showPage(page) {

    if (!PAGE_NAMES[page]) return;

    state.page = page;

    document.querySelectorAll('.page').forEach(el => {

        el.classList.toggle(
            'active',
            el.id === `${page}-page`
        );

    });

    document.querySelectorAll('.nav').forEach(b => {

        const active = b.dataset.page === page;

        b.classList.toggle('active', active);

        active
            ? b.setAttribute('aria-current', 'page')
            : b.removeAttribute('aria-current');

    });

    $('pageTitle').textContent = PAGE_NAMES[page];

    $('workspace').hidden =
        !state.evaluation || page === 'datasets';

    $('datasets-page').hidden = page !== 'datasets';

    if (page === 'rules' && state.evaluation) {
        loadRules();
    }

    if (page !== 'alerts') {
        pauseReplay();
    }

    window.scrollTo({
        top: 0,
        behavior: 'instant'
    });
}


// ==================== RUN HISTORY ====================

function renderRuns() {

    const prev = state.runId;

    selectOptions(
        $('runSelect'),

        state.runs.map(r => ({
            value: r.run_id,
            label: `Run #${r.run_id} · ${
                r.summary?.dataset_name ||
                r.summary?.evaluation_type ||
                'Analysis'
            }`
        })),

        state.runs.length ? null : 'No runs'
    );

    $('runSelect').disabled = !state.runs.length;

    if (prev !== null) {
        $('runSelect').value = String(prev);
    }

    $('runsTable').innerHTML = state.runs.length

        ? table(

            [
                'Run',
                'Evaluation type',
                'Dataset',
                'Imported',
                'Flows',
                'Prioritized',
                'Action'
            ],

            state.runs.map(r => [

                esc(r.run_id),

                esc(r.summary?.evaluation_type),

                esc(r.summary?.dataset_name ?? 'Prepared experiment'),

                esc(displayDate(r.imported_at)),

                number(
                    r.summary?.total_testing_flows ??
                    r.summary?.total_flows
                ),

                number(r.summary?.prioritized_alerts),

                `<button class="secondary"
                         data-select-run="${esc(r.run_id)}">

                    ${String(r.run_id) === String(prev)
                        ? 'View selected'
                        : 'Open run'}

                </button>`

            ])
        )

        : empty(
            'No analysis runs. Import the evaluation or upload a compatible CSV.'
        );
}


// ==================== LOAD SAVED ANALYSIS RUNS ====================

async function loadRuns({ preferred = null } = {}) {

    const token = ++state.runListToken;

    try {

        const d = await request('/runs');

        if (token !== state.runListToken) return;

        state.runs = Array.isArray(d.runs) ? d.runs : [];

        connection(
            true,
            d.source === 'mysql'
                ? 'MySQL connected'
                : 'API connected'
        );

        const exists = id =>
            state.runs.some(
                r => String(r.run_id) === String(id)
            );

        let id = exists(preferred)
            ? preferred
            : exists(state.runId)
            ? state.runId
            : state.runs.find(
                r => String(
                    r.summary?.evaluation_type
                ).toLowerCase() === 'held-out testing'
            )?.run_id ?? state.runs[0]?.run_id;

        renderRuns();

        if (id === undefined) {

            state.evaluation = null;
            state.runId = null;
            state.loadToken++;

            $('loading').hidden = true;
            $('workspace').hidden = true;
            $('downloadButton').disabled = true;

            showPage('datasets');

            notify(
                'No saved runs yet. Import an evaluation or upload a flow CSV.'
            );

            return;
        }

        await loadRun(id);

    } catch (e) {

        if (token !== state.runListToken) return;

        error(e.message);

        connection(false, 'API unavailable');

        $('loading').hidden = true;
    }
}


// ==================== LOAD SELECTED RUN ====================

async function loadRun(id) {

    const token = ++state.loadToken;

    pauseReplay();

    state.evaluation = null;
    state.runId = id;
    state.alertPage = 0;
    state.ruleToken++;

    $('ruleEvalSummary').textContent =
        'Select Evaluate on a saved enabled rule.';

    $('ruleEvalMatches').innerHTML = '';

    error();

    $('workspace').hidden = true;
    $('loading').hidden = false;
    $('downloadButton').disabled = true;

    $('runSelect').value = String(id);

    renderRuns();

    try {

        const [
            evaluation,
            raw,
            correlated,
            prioritized
        ] = await Promise.all([

            request(route('/evaluation', id)),

            ...['raw', 'correlated', 'prioritized'].map(
                stage => request(
                    route(`/alerts?stage=${stage}`, id)
                )
            )

        ]);

        if (token !== state.loadToken) return;

        for (const x of [
            evaluation,
            raw,
            correlated,
            prioritized
        ]) {

            if (
                x.run_id != null &&
                String(x.run_id) !== String(id)
            ) {
                throw new Error(
                    'Backend returned a different analysis run.'
                );
            }
        }

        for (const [stage, response] of Object.entries({
            raw,
            correlated,
            prioritized
        })) {

            if (!Array.isArray(response.alerts)) {
                throw new Error(`Invalid ${stage} alert response.`);
            }
        }

        state.evaluation = evaluation;

        state.alerts = {
            raw: raw.alerts,
            correlated: correlated.alerts,
            prioritized: prioritized.alerts
        };

        $('runType').textContent =
            summary().evaluation_type ?? 'Stored analysis';

        $('runDate').textContent = `Imported: ${
            displayDate(
                evaluation.imported_at ??
                state.runs.find(
                    r => String(r.run_id) === String(id)
                )?.imported_at
            )
        }`;

        renderAll();

        showPage(state.page);

        $('downloadButton').disabled = false;

        connection(
            true,
            evaluation.source === 'mysql'
                ? 'MySQL connected'
                : 'API connected'
        );

    } catch (e) {

        if (token !== state.loadToken) return;

        state.evaluation = null;

        error(`Could not load run #${id}: ${e.message}`);

        $('runType').textContent = 'Run unavailable';
        $('runDate').textContent = '—';

    } finally {

        if (token === state.loadToken) {
            $('loading').hidden = true;
        }
    }
}

function renderAll() {

    renderDashboard();
    renderAlertPage();
    resetReplay();
    renderCorrelation();
    renderForensics();
    renderNetwork();
    renderHeatmaps();
    renderEvaluation();

}


// ==================== PAGE 1: MAIN DASHBOARD ====================

function renderDashboard() {

    const s = summary();
    const a = state.alerts;
    const m = proposed();

    const portCount =
        counts(a.correlated, r => r.dst_port).size;

    const critical =
        a.correlated.filter(
            r => severity(r) === 'CRITICAL'
        ).length;

    const n =
        s.total_testing_flows ?? s.total_flows;

    const by =
        counts(a.raw, r => r.engine);

    kpis('overviewKpis', [

        {
            label: 'Analyzed flows',
            value: number(n),
            note: finite(s.attack_flows)
                ? `${number(s.benign_flows)} benign · ${number(s.attack_flows)} attacks`
                : 'Ground truth not available',
            color: 'blue'
        },

        {
            label: 'Raw engine alerts',
            value: number(a.raw.length),
            note: 'All rule-trigger events',
            color: 'cyan'
        },

        {
            label: 'Correlated alerts',
            value: number(a.correlated.length),
            note: `${number(portCount)} distinct flagged destination ports`,
            color: 'purple'
        },

        {
            label: 'Prioritized alerts',
            value: number(a.prioritized.length),
            note: `${number(critical)} critical among correlated flows`,
            color: 'green'
        }

    ]);

    bars('pipelineBars', [

        {
            label: 'Raw engine events',
            value: a.raw.length,
            color: 'cyan'
        },

        {
            label: 'Correlated flows',
            value: a.correlated.length,
            color: 'purple'
        },

        {
            label: 'Prioritized flows',
            value: a.prioritized.length,
            color: 'green'
        }

    ]);

    $('pipelineNote').textContent =
        `Deduplication reduction: ${percent(s.deduplication_reduction)}
         · Overall event reduction: ${percent(s.overall_alert_reduction)}`;

    if (m) {

        mini('metricSnapshot', [

            ['Accuracy', metric(m.Accuracy)],
            ['Precision', metric(m.Precision)],
            ['Recall', metric(m.Recall)],
            ['F1-score', metric(m['F1-score'])]

        ]);

    } else {

        $('metricSnapshot').innerHTML =
            empty('No labeled evaluation is available for this run.');
    }

    columnChart('engineBars', ENGINES.map(e => ({
        label: e,
        values: [{value: by.get(e) || 0, color: e}]
    })));

    donut('severityDonut', a.correlated);

    $('recentAlerts').innerHTML = alertTable(

        [...a.prioritized]
            .sort((x, y) =>
                Number(score(y)) - Number(score(x))
            )
            .slice(0, 5)

    );
}


// ==================== PAGE 2: ALERT INVESTIGATION ====================

function renderAlertPage() {

    const stage = $('alertStage').value;

    const q =
        $('alertSearch').value.trim().toLowerCase();

    const level = $('severityFilter').value;
    const engine = $('engineFilter').value;

    state.filtered = state.alerts[stage].filter(a =>

        (!level || severity(a) === level)

        &&

        (!engine || enginesOf(a).includes(engine))

        &&

        (
            !q ||
            [
                a.flow_id,
                a.dst_port,
                enginesOf(a).join(' '),
                rulesOf(a).join(' '),
                a.evidence
            ].join(' ').toLowerCase().includes(q)
        )

    );

    const size = 20;

    const last = Math.max(
        0,
        Math.ceil(state.filtered.length / size) - 1
    );

    state.alertPage = Math.min(
        last,
        Math.max(0, state.alertPage)
    );

    const begin = state.alertPage * size;

    const rows =
        state.filtered.slice(begin, begin + size);

    $('alertResults').innerHTML = alertTable(
        rows,
        {
            raw: stage === 'raw',
            evidence: true
        }
    );

    $('alertPageInfo').textContent =

        `${rows.length ? begin + 1 : 0}–${begin + rows.length}
         of ${number(state.filtered.length)} matching records`;

    $('alertPrev').disabled = state.alertPage === 0;

    $('alertNext').disabled = state.alertPage >= last;

    $('exportAlerts').disabled = !state.filtered.length;
}


// ==================== DATASET REPLAY ====================

function pauseReplay() {

    if (state.replayTimer) {

        clearInterval(state.replayTimer);

        state.replayTimer = null;
        state.replayState = 'Paused';

        renderReplay();
    }
}

function renderReplay() {

    const a = state.alerts.prioritized;

    const idx = state.replayIndex;

    $('replayProgress').textContent =
        `${number(idx)} / ${number(a.length)} alerts replayed`;

    $('replayFill').style.width =
        `${a.length ? idx / a.length * 100 : 0}%`;

    $('replayState').textContent = state.replayState;

    $('replayStart').disabled =
        !a.length ||
        !!state.replayTimer ||
        idx >= a.length;

    $('replayPause').disabled = !state.replayTimer;

    $('replayTable').innerHTML = idx

        ? alertTable(

            a.slice(Math.max(0, idx - 10), idx)
                .map((x, i) => ({
                    ...x,
                    _sequence: Math.max(0, idx - 10) + i + 1
                }))
                .reverse(),

            { sequence: true }
        )

        : empty('Start replay to display saved alerts in order.');
}

function resetReplay() {

    clearInterval(state.replayTimer);

    state.replayTimer = null;
    state.replayIndex = 0;
    state.replayState = 'Ready';

    renderReplay();
}

function startReplay() {

    if (
        state.replayTimer ||
        state.replayIndex >= state.alerts.prioritized.length
    ) {
        return;
    }

    state.replayState = 'Replaying';

    state.replayTimer = setInterval(() => {

        state.replayIndex++;

        if (
            state.replayIndex >= state.alerts.prioritized.length
        ) {

            clearInterval(state.replayTimer);

            state.replayTimer = null;
            state.replayState = 'Complete';
        }

        renderReplay();

    }, Number($('replayInterval').value));

    renderReplay();
}


// ==================== HEATMAP COMPONENT ====================

function heat(id, rowLabels, colLabels, countFn) {

    if (!rowLabels.length || !colLabels.length) {

        $(id).innerHTML = empty('No records to display.');

        return;
    }

    const values = rowLabels.map(
        r => colLabels.map(c => countFn(r, c))
    );

    const max = Math.max(1, ...values.flat());

    $(id).innerHTML = `

        <div class="table-wrap">

            <table class="heat-table">

                <thead>

                    <tr>

                        <th scope="col">Group</th>

                        ${colLabels.map(c =>
                            `<th scope="col">${esc(c)}</th>`
                        ).join('')}

                    </tr>

                </thead>

                <tbody>

                    ${rowLabels.map((r, i) => `

                        <tr>

                            <th scope="row">${esc(r)}</th>

                            ${values[i].map(v => `

                                <td class="heat-cell"
                                    style="background:rgba(
                                        0,151,194,
                                        ${0.09 + 0.61 * v / max}
                                    )">

                                    ${number(v)}

                                </td>

                            `).join('')}

                        </tr>

                    `).join('')}

                </tbody>

            </table>

        </div>

        <p class="muted">
            Cell values are counts. Darker to brighter
            indicates lower to higher counts in this matrix.
        </p>

    `;
}


// ==================== PAGE 3: CORRELATION ====================

function renderCorrelation() {

    const a = state.alerts.correlated;
    const s = summary();

    const agreement =
        counts(a, r => r.engine_count);

    const avg = a.length

        ? a.reduce(
            (acc, r) => acc + Number(r.engine_count || 0),
            0
        ) / a.length

        : null;

    const levels = counts(a, severity);

    kpis('correlationKpis', [

        {
            label: 'Correlated flows',
            value: number(a.length),
            note: 'One record per flagged flow',
            color: 'purple'
        },

        {
            label: 'Mean engine agreement',
            value: number(avg, 2),
            note: 'Distinct engines per flow',
            color: 'cyan'
        },

        {
            label: 'Duplicate event reduction',
            value: percent(s.deduplication_reduction),
            note: 'Raw → correlated',
            color: 'green'
        },

        {
            label: 'Critical correlated flows',
            value: number(levels.get('CRITICAL') || 0),
            note: 'Final severity ≥ 3.5',
            color: 'red'
        }

    ]);

    columnChart('agreementBars', [1, 2, 3].map(n => ({
        label: n + (n === 1 ? ' engine' : ' engines'),
        values: [{
            value: agreement.get(String(n)) || 0,
            color: n === 3 ? 'green' : n === 2 ? 'purple' : 'blue'
        }]
    })));

    mini('scoreConfig', [

        ['Agreement bonus', number(s.agreement_bonus, 1)],

        ['Threshold', number(s.severity_threshold, 1)]

    ]);

    heat(

        'agreementHeatmap',

        ['1 engine', '2 engines', '3 engines'],

        LEVELS,

        (r, l) => a.filter(x =>

            `${x.engine_count} engine${
                Number(x.engine_count) === 1 ? '' : 's'
            }` === r

            && severity(x) === l

        ).length

    );
}


// ==================== PAGE 4: FORENSICS ====================

function renderForensics() {

    const raw = state.alerts.raw;
    const a = state.alerts.correlated;

    const byRule = counts(raw, r => r.rule);

    bars(
        'ruleBars',
        barItems(byRule, 8, 'purple')
    );

    columnChart('portBars', top(counts(a, r => r.dst_port), 8).map(([port, value]) => ({
        label: 'Port ' + port,
        values: [{value, color: 'cyan'}]
    })));

    selectOptions(

        $('forensicRule'),

        top(byRule).map(([value, count]) => ({
            value,
            label: `${value} (${count})`
        })),

        'All rules'
    );

    renderRuleEvidence();
}

function renderRuleEvidence() {

    const rule = $('forensicRule').value;

    const rows = state.alerts.raw.filter(
        a => !rule || a.rule === rule
    );

    $('ruleEvidence').innerHTML = `

        <p class="muted">
            Showing ${Math.min(20, rows.length)}
            of ${number(rows.length)} matching raw events.
        </p>

    ` + alertTable(
        rows.slice(0, 20),
        {
            raw: true,
            evidence: true
        }
    );
}


// ==================== PAGE 5: NETWORK GRAPH ====================

function renderNetwork() {

    const ports = top(
        counts(state.alerts.correlated, a => a.dst_port)
    );

    selectOptions(

        $('graphPort'),

        ports.map(([value, count]) => ({

            value,

            label: `Port ${value} (${count} flows)`

        })),

        'All ports (top 6 shown)'

    );

    $('graphLegend').innerHTML = legend();

    drawGraph();
}

function renderNetworkAnalytics(rows) {

    const ports = top(counts(rows, a => a.dst_port), 6);

    const canvas = $('networkCanvas');
    const ctx = canvas.getContext('2d');

    const W = canvas.width;
    const H = canvas.height;

    ctx.clearRect(0, 0, W, H);
    ctx.fillStyle = '#10172a';
    ctx.fillRect(0, 0, W, H);

    // Aggregate correlated flows by engine and port

    const data = ports.map(([port, total]) => {

        const flows = rows.filter(
            a => String(a.dst_port) === port
        );

        return {
            port,
            total,

            hits: ENGINES.map(e =>
                flows.filter(a =>
                    enginesOf(a).includes(e)
                ).length
            )
        };
    });

    // Generate heatmap

    heat(
        'networkEnginePortHeatmap',
        data.map(p => p.port),
        ENGINES,
        (p, e) =>
            data.find(d => d.port === p)
                .hits[ENGINES.indexOf(e)]
    );

    $('networkMapNote').textContent =
        'Showing ' +
        data.reduce((sum, p) => sum + p.total, 0) +
        ' of ' + rows.length +
        ' matching correlated flows. ' +
        'A flow can contribute to multiple engines.';

    // Handle empty filters

    if (!data.length) {

        ctx.fillStyle = '#9fb0ca';
        ctx.font = '18px system-ui';
        ctx.textAlign = 'center';

        ctx.fillText(
            'No matching flows',
            W / 2,
            H / 2
        );

        return;
    }

    // Graph positioning

    const left = 30;
    const right = W - 250;

    const leftWidth = 225;
    const rightWidth = 220;

    const engineY = i => 108 + i * 130;

    const portY = i =>
        data.length === 1
            ? H / 2
            : 76 + i * (H - 120) /
                (data.length - 1);

    const maxHits = Math.max(
        1,
        ...data.flatMap(p => p.hits)
    );

    // Draw weighted connections

    data.forEach((p, j) => {

        p.hits.forEach((n, i) => {

            if (!n) return;

            ctx.beginPath();

            ctx.moveTo(
                left + leftWidth,
                engineY(i)
            );

            ctx.bezierCurveTo(
                W * 0.46,
                engineY(i),
                W * 0.60,
                portY(j),
                right,
                portY(j)
            );

            ctx.strokeStyle = COLORS[ENGINES[i]];
            ctx.globalAlpha = 0.53;

            ctx.lineWidth =
                1.5 + 14 * Math.sqrt(n / maxHits);

            ctx.stroke();
        });
    });

    ctx.globalAlpha = 1;

    // Function for drawing graph nodes

    function node(x, y, w, title, detail, color) {

        ctx.beginPath();

        ctx.roundRect(x, y - 27, w, 54, 9);

        ctx.fillStyle = '#17243a';
        ctx.strokeStyle = color;
        ctx.lineWidth = 1.5;

        ctx.fill();
        ctx.stroke();

        ctx.textAlign = 'left';

        ctx.fillStyle = color;
        ctx.font = 'bold 16px system-ui';

        ctx.fillText(title, x + 13, y - 3);

        ctx.fillStyle = '#b4c4dd';
        ctx.font = '13px system-ui';

        ctx.fillText(detail, x + 13, y + 16);
    }

    // Draw detection engine nodes

    ENGINES.forEach((e, i) => {

        const total = data.reduce(
            (sum, p) => sum + p.hits[i],
            0
        );

        node(
            left,
            engineY(i),
            leftWidth,
            e,
            total + ' linked flows',
            COLORS[e]
        );
    });

    // Draw destination port nodes

    data.forEach((p, i) => {

        node(
            right,
            portY(i),
            rightWidth,
            'Port ' + p.port,
            p.total + ' unique flagged flows',
            COLORS.cyan
        );
    });

    // Column headings

    ctx.textAlign = 'left';
    ctx.fillStyle = '#aabbd4';
    ctx.font = 'bold 13px system-ui';

    ctx.fillText(
        'CONTRIBUTING ENGINES',
        left,
        24
    );

    ctx.fillText(
        'DESTINATION PORTS',
        right,
        24
    );
}

function drawGraph() {

    const p = $('graphPort').value;
    const sev = $('graphSeverity').value;

    const all = state.alerts.correlated.filter(a =>

        (!p || String(a.dst_port) === p)

        &&

        (!sev || severity(a) === sev)

    );

    const ports = top(
        counts(all, a => a.dst_port),
        p ? 1 : 6
    );
    renderNetworkAnalytics(all);
    state.graphRows = [];

    const groups = ports.map(([port, count]) => {

        const items = all

            .filter(a => String(a.dst_port) === port)

            .sort((a, b) =>
                Number(score(b)) - Number(score(a))
            )

            .slice(0, p ? 20 : 4);

        return `

            <div class="graph-group">

                <div class="flow-nodes">

                    ${items.map(a => {

                        const i = state.graphRows.push(a) - 1;

                        return `

                            <button class="flow-node"
                                    data-flow-index="${i}"
                                    style="--accent:${
                                        COLORS[severity(a)] ?? '#8392ac'
                                    }">

                                ${esc(a.flow_id)}
                                · ${esc(severity(a))}

                            </button>

                        `;

                    }).join('')}

                </div>

                <div class="connector" aria-hidden="true"></div>

                <div class="port-node">

                    Port ${esc(port)}

                    <small>
                        ${number(count)} flagged flows
                    </small>

                </div>

            </div>

        `;

    }).join('');

    $('graphView').innerHTML =
        groups || empty('No flows match the current filters.');

    $('graphNote').textContent =

        `Showing ${state.graphRows.length} of
         ${all.length} matching flows
         (${ports.length} destination ports).

         ${p
            ? 'Up to 20 flows for the selected port.'
            : 'Up to four highest-severity flows per top six ports.'}

         Select a port to focus the graph.`;

    $('graphDetail').textContent =
        'Select a flow to inspect its evidence.';
}


// ==================== PAGE 7: STATISTICS ====================

function renderHeatmaps() {
    const a = state.alerts.correlated;
    const ports = top(counts(a, r => r.dst_port), 10).map(([p]) => p);

    heat(
        'portHeatmap',
        ports.map(p => 'Port ' + p),
        LEVELS,
        (p,l) => a.filter(x =>
            'Port ' + x.dst_port === p && severity(x) === l
        ).length
    );

    severityStackedBars('engineHeatmap', a);
}



// ==================== PAGE 8: PERFORMANCE EVALUATION ====================

function renderEvaluation() {

    const s = summary();

    const m = proposed();

    const b = baseline();

    $('evalType').textContent =
        s.evaluation_type ?? 'Analysis';

    kpis('evaluationKpis', [

        {
            label: 'Accuracy',
            value: metric(m?.Accuracy),

            note: m
                ? 'Proposed · all labeled flows'
                : 'No ground truth',

            color: 'cyan'
        },

        {
            label: 'Precision',
            value: metric(m?.Precision),
            note: 'Flagged flows labeled as attacks',
            color: 'green'
        },

        {
            label: 'Recall',
            value: metric(m?.Recall),
            note: 'Actual attack flows detected',
            color: 'blue'
        },

        {
            label: 'False positive rate',
            value: metric(m?.['False Positive Rate']),
            note: 'Benign flows flagged',
            color: 'purple'
        }

    ]);

    const data = metrics();

    const names = [
        'Accuracy',
        'Precision',
        'Recall',
        'F1-score',
        'False Positive Rate'
    ];

    $('metricsTable').innerHTML = data.length

        ? table(

            [
                'System',
                ...names,
                'Alert events',
                'Detected flows'
            ],

            data.map(r => [

                esc(r.System),

                ...names.map(n => metric(r[n])),

                number(r['Alert Count']),

                number(r['Detected Flows'])

            ]),

            data.findIndex(
                r => r.System === 'Proposed System'
            )
        )

        : empty(
            'Classification metrics are unavailable for this input.'
        );

    $('evaluationNote').textContent = m

        ? `Evaluation scope: ${
            number(s.total_testing_flows ?? s.total_flows)
        } flows.

        Alert events and unique detected flows are separate counts.
        The engines are Python heuristics, not actual Snort,
        Suricata or Zeek deployments.`

        : `Unlabeled input can generate alerts, but accuracy,
           precision, recall, F1-score and false-positive rate
           cannot be calculated.`;

    if (m && b) {
        const metricGroups = [
            ['Accuracy', 'Accuracy'],
            ['Precision', 'Precision'],
            ['Recall', 'Recall'],
            ['F1-score', 'F1-score'],
            ['False Positive Rate', 'FP rate']
        ];
        columnChart('metricsBars', metricGroups.map(([key, label]) => ({
            label,
            values: [
                {
                    label: 'Uncorrelated union',
                    value: finite(b[key]) ? Number(b[key]) * 100 : null,
                    color: 'blue'
                },
                {
                    label: 'Proposed',
                    value: finite(m[key]) ? Number(m[key]) * 100 : null,
                    color: 'green'
                }
            ]
        })), {
            max: 100,
            format: v => percent(v),
            axisFormat: v => number(v) + '%',
            series: [
                {label: 'Uncorrelated union', color: 'blue'},
                {label: 'Proposed', color: 'green'}
            ]
        });
    } else {
        $('metricsBars').innerHTML = empty('No comparable labeled results.');
    }



    $('confusionMatrix').innerHTML = m

        ? `

            <div class="matrix">

                <div>Actual ↓ / predicted →</div>
                <div>Attack</div>
                <div>Benign</div>

                <div>Attack</div>

                <div class="correct">
                    TP
                    <strong>${number(m.TP)}</strong>
                </div>

                <div class="wrong">
                    FN
                    <strong>${number(m.FN)}</strong>
                </div>

                <div>Benign</div>

                <div class="wrong">
                    FP
                    <strong>${number(m.FP)}</strong>
                </div>

                <div class="correct">
                    TN
                    <strong>${number(m.TN)}</strong>
                </div>

            </div>

        `

        : empty('No labeled confusion matrix.');

    const cats =
        state.evaluation.categories ?? [];

    $('categoryTable').innerHTML = cats.length

        ? table(

            [
                'Actual category',
                'Total flows',
                'Union flagged',
                'Proposed flagged',
                'Proposed flagged %'
            ],

            cats.map(c => [

                esc(c.category),
                number(c.Total_Flows),
                number(c.Baseline_Detected),
                number(c.Proposed_Detected),
                percent(c.Proposed_Flagged_Percentage)

            ])

        )

        : empty('No category metrics available.');
}


// ==================== PAGE 6: CUSTOM ALERT RULES ====================

async function loadRules() {

    const token = ++state.ruleListToken;

    try {

        const data = await request('/rules');

        if (token !== state.ruleListToken) return;

        state.ruleList = Array.isArray(data)
            ? data
            : (data.rules ?? []);

        renderRules();

    } catch (e) {

        if (token === state.ruleListToken) {

            $('ruleList').innerHTML =

                empty(`Could not load rules: ${e.message}`);
        }
    }
}

function renderRules() {

    $('ruleList').innerHTML = state.ruleList.length

        ? state.ruleList.map(r => `

            <div class="rule-item">

                <div class="section-head">

                    <h3>${esc(r.name)}</h3>

                    <span class="pill ${r.enabled ? '' : 'neutral'}">

                        ${r.enabled ? 'Enabled' : 'Disabled'}

                    </span>

                </div>

                <p>

                    Port: ${esc(r.destination_port ?? 'Any')}

                    · Severity ≥ ${number(r.min_severity, 1)}

                    · Engines ≥ ${number(r.min_engines)}

                </p>

                <p>
                    Updated: ${esc(displayDate(r.updated_at))}
                </p>

                <div class="rule-actions">

                    <button class="primary"
                            data-rule-action="evaluate"
                            data-id="${esc(r.id)}"
                            ${r.enabled ? '' : 'disabled'}>

                        Evaluate

                    </button>

                    <button class="secondary"
                            data-rule-action="edit"
                            data-id="${esc(r.id)}">

                        Edit

                    </button>

                    <button class="danger"
                            data-rule-action="delete"
                            data-id="${esc(r.id)}">

                        Delete

                    </button>

                </div>

            </div>

        `).join('')

        : empty('No custom rules yet. Create one to filter stored alerts.');
}

function resetRuleForm() {

    state.editRule = null;

    $('ruleForm').reset();

    $('ruleFormTitle').textContent = 'Create triage rule';

    $('saveRule').textContent = 'Save rule';

    $('cancelRule').hidden = true;
}

function editRule(r) {

    state.editRule = r.id;

    $('ruleFormTitle').textContent = 'Edit triage rule';

    $('saveRule').textContent = 'Update rule';

    $('cancelRule').hidden = false;

    $('ruleName').value = r.name;

    $('rulePort').value = r.destination_port ?? '';

    $('ruleSeverity').value = r.min_severity;

    $('ruleEngines').value = r.min_engines;

    $('ruleEnabled').checked = !!r.enabled;

    $('ruleName').focus();
}


// ==================== CREATE / UPDATE RULE ====================

async function saveRule(e) {

    e.preventDefault();

    const form = $('ruleForm');

    if (!form.reportValidity()) return;

    const name = $('ruleName').value.trim();

    if (!name) {

        $('ruleMessage').textContent = 'Enter a rule name.';

        return;
    }

    const payload = {

        name,

        destination_port:
            $('rulePort').value === ''
                ? null
                : Number($('rulePort').value),

        min_severity: Number($('ruleSeverity').value),

        min_engines: Number($('ruleEngines').value),

        enabled: $('ruleEnabled').checked

    };

    const id = state.editRule;

    $('saveRule').disabled = true;

    $('ruleMessage').textContent = 'Saving...';

    try {

        await request(

            id === null
                ? '/rules'
                : `/rules/${encodeURIComponent(id)}`,

            {

                method: id === null ? 'POST' : 'PUT',

                headers: {
                    'Content-Type': 'application/json'
                },

                body: JSON.stringify(payload)

            }
        );

        resetRuleForm();

        $('ruleMessage').textContent =
            'Rule saved in MySQL.';

        await loadRules();

    } catch (e) {

        $('ruleMessage').textContent = e.message;

    } finally {

        $('saveRule').disabled = false;
    }
}


// ==================== DELETE / EVALUATE RULE ====================

async function ruleAction(action, id) {

    const r = state.ruleList.find(
        x => String(x.id) === String(id)
    );

    if (!r) return;

    if (action === 'edit') {

        editRule(r);

        return;
    }

    if (action === 'delete') {

        if (!window.confirm(`Delete rule "${r.name}"?`)) {
            return;
        }

        try {

            await request(

                `/rules/${encodeURIComponent(id)}`,

                { method: 'DELETE' }

            );

            if (String(state.editRule) === String(id)) {

                resetRuleForm();
            }

            $('ruleMessage').textContent =
                'Rule deleted.';

            state.ruleToken++;

            $('ruleEvalSummary').textContent =
                'Select Evaluate on a saved enabled rule.';

            $('ruleEvalMatches').innerHTML = '';

            await loadRules();

        } catch (e) {

            $('ruleMessage').textContent = e.message;
        }

        return;
    }

    if (action === 'evaluate') {

        const token = ++state.ruleToken;

        const run = state.runId;

        $('ruleEvalSummary').textContent =
            'Evaluating saved alerts...';

        $('ruleEvalMatches').innerHTML = '';

        try {

            const d = await request(

                route(
                    `/rules/${encodeURIComponent(id)}/evaluate`,
                    run
                )

            );

            if (token !== state.ruleToken) return;

            const matches = d.matches ?? [];

            $('ruleEvalSummary').textContent =

                `${d.rule_name ?? r.name}
                 · Run #${d.run_id ?? run}
                 · ${number(d.matched_count)}
                 of ${number(d.scanned_alerts)}
                 correlated alerts match.

                 Showing up to 50 matches.`;

            $('ruleEvalMatches').innerHTML = alertTable(

                matches.slice(0, 50),

                { evidence: true }

            );

        } catch (e) {

            if (token === state.ruleToken) {

                $('ruleEvalSummary').textContent = e.message;
            }
        }
    }
}


// ==================== REPORT DOWNLOAD ====================

function download(name, text, type) {

    const blob = new Blob([text], { type });

    const url = URL.createObjectURL(blob);

    const a = document.createElement('a');

    a.href = url;

    a.download = name;

    document.body.append(a);

    a.click();

    a.remove();

    setTimeout(
        () => URL.revokeObjectURL(url),
        1000
    );
}


// ==================== SAFE CSV FORMATTING ====================

function csvCell(x) {

    let s = x == null

        ? ''

        : Array.isArray(x)

        ? x.join(', ')

        : String(x);

    if (

        typeof x !== 'number'

        &&

        /^[\s\u0000-\u001f]*[=+\-@\t\r\n]/.test(s)

    ) {

        s = "'" + s;
    }

    return `"${s.replace(/"/g, '""')}"`;
}

function exportAlerts() {

    const stage = $('alertStage').value;

    const rows = state.filtered;

    const keys = stage === 'raw'

        ? [
            'flow_id',
            'dst_port',
            'engine',
            'rule',
            'severity',
            'evidence'
        ]

        : [
            'flow_id',
            'dst_port',
            'engines_triggered',
            'rules_triggered',
            'engine_count',
            'alert_count',
            'max_severity',
            'final_severity',
            'severity_level',
            'evidence'
        ];

    download(

        `ids-run-${state.runId}-${stage}-alerts.csv`,

        [

            keys.map(csvCell).join(','),

            ...rows.map(a =>

                keys.map(k => csvCell(a[k])).join(',')

            )

        ].join('\r\n'),

        'text/csv;charset=utf-8'

    );
}

function exportReport() {

    if (!state.evaluation) return;

    download(

        `ids-run-${state.runId}-report.json`,

        JSON.stringify({

            run_id: state.runId,

            source: state.evaluation.source,

            imported_at: state.evaluation.imported_at,

            summary: summary(),

            metrics: metrics(),

            categories: state.evaluation.categories ?? [],

            alerts: state.alerts

        }, null, 2),

        'application/json'
    );
}


// ==================== PAGE 9: DATASET UPLOAD ====================

async function uploadDataset(e) {

    e.preventDefault();

    const file = $('datasetFile').files[0];

    if (!file) {

        $('uploadMessage').textContent =
            'Select a CSV file.';

        return;
    }

    if (

        !file.name.toLowerCase().endsWith('.csv')

        || file.size === 0

        || file.size > 10 * 1024 * 1024

    ) {

        $('uploadMessage').textContent =
            'Select a nonempty CSV up to 10 MB.';

        return;
    }

    const body = new FormData();

    body.append('file', file);

    $('uploadButton').disabled = true;

    $('datasetFile').disabled = true;

    $('uploadMessage').textContent =
        'Uploading CSV and running calibrated detection...';

    try {

        const d = await request('/upload', {

            method: 'POST',

            body

        });

        if (d.run_id == null) {

            throw new Error(
                'Upload completed without a run ID. Refresh run history.'
            );
        }

        $('uploadMessage').textContent =
            `Saved analysis run #${d.run_id}.`;

        $('uploadForm').reset();

        $('fileName').textContent = 'No file selected';

        await loadRuns({ preferred: d.run_id });

        if (

            state.evaluation

            && String(state.runId) === String(d.run_id)

        ) {

            notify(
                `Uploaded dataset saved as run #${d.run_id}. Viewing its results.`
            );

            showPage('dashboard');
        }

    } catch (e) {

        $('uploadMessage').textContent =
            `Upload failed: ${e.message}`;

    } finally {

        $('uploadButton').disabled = false;

        $('datasetFile').disabled = false;
    }
}


// ==================== EVENT LISTENERS ====================

function bind() {

    // Sidebar navigation

    document.querySelectorAll('.nav').forEach(b => {

        b.addEventListener('click', () =>
            showPage(b.dataset.page)
        );

    });

    document.querySelectorAll('[data-go]').forEach(b => {

        b.addEventListener('click', () =>
            showPage(b.dataset.go)
        );

    });


    // Refresh and run selection

    $('refreshButton').addEventListener(
        'click',
        () => loadRuns()
    );

    $('runSelect').addEventListener(
        'change',
        e => loadRun(e.target.value)
    );

    $('runsTable').addEventListener('click', e => {

        const b = e.target.closest('[data-select-run]');

        if (b) {

            showPage('dashboard');

            loadRun(b.dataset.selectRun);
        }

    });


    // Download reports

    $('downloadButton').addEventListener(
        'click',
        exportReport
    );

    $('exportAlerts').addEventListener(
        'click',
        exportAlerts
    );


    // Alert filters

    [

        'alertStage',
        'alertSearch',
        'severityFilter',
        'engineFilter'

    ].forEach(id => {

        $(id).addEventListener(

            id === 'alertSearch' ? 'input' : 'change',

            () => {

                state.alertPage = 0;

                renderAlertPage();
            }

        );

    });

    $('clearFilters').addEventListener('click', () => {

        [

            'alertSearch',
            'severityFilter',
            'engineFilter'

        ].forEach(id => $(id).value = '');

        state.alertPage = 0;

        renderAlertPage();

    });


    // Alert pagination

    $('alertPrev').addEventListener('click', () => {

        state.alertPage--;

        renderAlertPage();

    });

    $('alertNext').addEventListener('click', () => {

        state.alertPage++;

        renderAlertPage();

    });


    // Replay controls

    $('replayStart').addEventListener(
        'click',
        startReplay
    );

    $('replayPause').addEventListener(
        'click',
        pauseReplay
    );

    $('replayReset').addEventListener(
        'click',
        resetReplay
    );

    $('replayInterval').addEventListener('change', () => {

        if (state.replayTimer) {

            pauseReplay();

            startReplay();
        }

    });


    // Forensics

    $('forensicRule').addEventListener(
        'change',
        renderRuleEvidence
    );


    // Network graph filters

    ['graphPort', 'graphSeverity'].forEach(id => {

        $(id).addEventListener('change', drawGraph);

    });

    $('graphView').addEventListener('click', e => {

        const b = e.target.closest('[data-flow-index]');

        if (!b) return;

        const a =
            state.graphRows[Number(b.dataset.flowIndex)];

        if (!a) return;

        $('graphDetail').innerHTML = `

            <strong>
                ${esc(a.flow_id)}
                · Port ${esc(a.dst_port)}
                · ${badge(a)}
            </strong>

            <br>

            Engines: ${esc(enginesOf(a).join(', '))}

            <br>

            Rules: ${esc(rulesOf(a).join(', '))}

            <br>

            Evidence: ${esc(a.evidence)}

        `;

    });


    // Custom alert rules

    $('ruleForm').addEventListener(
        'submit',
        saveRule
    );

    $('cancelRule').addEventListener(
        'click',
        resetRuleForm
    );

    $('refreshRules').addEventListener(
        'click',
        loadRules
    );

    $('ruleList').addEventListener('click', e => {

        const b = e.target.closest('[data-rule-action]');

        if (b) {

            ruleAction(
                b.dataset.ruleAction,
                b.dataset.id
            );
        }

    });


    // Dataset upload

    $('uploadForm').addEventListener(
        'submit',
        uploadDataset
    );

    $('datasetFile').addEventListener('change', () => {

        $('fileName').textContent =

            $('datasetFile').files[0]?.name

            ?? 'No file selected';

    });

    $('featureList').innerHTML =

        FEATURES.map(f => `<li>${esc(f)}</li>`).join('');


    // Initialize application

    showPage('dashboard');

    loadRuns();

}


// ==================== APPLICATION START ====================

bind();
})();