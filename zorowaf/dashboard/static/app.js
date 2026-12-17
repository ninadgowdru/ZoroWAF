// ZoroWAF - Frontend Dashboard Application v2.0

let threatChartInstance = null;
let currentEvents = [];
let activeTab = 'overview';

document.addEventListener('DOMContentLoaded', () => {
    initChart();
    refreshData();
    fetchModelInfo();
    setInterval(refreshData, 2500);
});

function switchTab(tabId) {
    activeTab = tabId;
    const tabs = ['overview', 'playground', 'incidents', 'model'];
    tabs.forEach(t => {
        const viewEl = document.getElementById(`view-${t}`);
        const btnEl = document.getElementById(`tab-${t}`);
        if (t === tabId) {
            viewEl.classList.remove('hidden');
            btnEl.classList.add('border-indigo-500', 'text-indigo-400');
            btnEl.classList.remove('border-transparent', 'text-gray-400');
        } else {
            viewEl.classList.add('hidden');
            btnEl.classList.remove('border-indigo-500', 'text-indigo-400');
            btnEl.classList.add('border-transparent', 'text-gray-400');
        }
    });

    if (tabId === 'overview' && threatChartInstance) {
        threatChartInstance.resize();
    }
}

function initChart() {
    const ctx = document.getElementById('threatChart');
    if (!ctx) return;

    threatChartInstance = new Chart(ctx, {
        type: 'doughnut',
        data: {
            labels: ['SQLi', 'XSS', 'SSRF', 'CMDI', 'Path Traversal', 'Rules/Rate'],
            datasets: [{
                data: [0, 0, 0, 0, 0, 0],
                backgroundColor: [
                    '#f59e0b', // Amber (SQLi)
                    '#a855f7', // Purple (XSS)
                    '#f43f5e', // Rose (SSRF)
                    '#06b6d4', // Cyan (CMDI)
                    '#ec4899', // Pink (Path Traversal)
                    '#64748b'  // Slate (Rules / Rate Limit)
                ],
                borderWidth: 2,
                borderColor: '#111827'
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: {
                    position: 'bottom',
                    labels: {
                        color: '#9ca3af',
                        font: { size: 10 },
                        padding: 10
                    }
                }
            },
            cutout: '70%'
        }
    });
}

async function refreshData() {
    try {
        const res = await fetch('/api/waf/metrics');
        if (!res.ok) return;
        const data = await res.json();

        document.getElementById('stat-total').innerText = data.total_requests.toLocaleString();
        document.getElementById('stat-blocked').innerText = data.blocked_requests.toLocaleString();
        document.getElementById('stat-allowed').innerText = data.allowed_requests.toLocaleString();
        document.getElementById('stat-latency').innerText = `${data.avg_latency_ms.toFixed(2)} ms`;

        const breakdown = data.attack_breakdown || {};
        document.getElementById('count-sqli').innerText = breakdown.SQLI || 0;
        document.getElementById('count-xss').innerText = breakdown.XSS || 0;
        document.getElementById('count-ssrf').innerText = breakdown.SSRF || 0;
        const cmdiEl = document.getElementById('count-cmdi');
        if (cmdiEl) cmdiEl.innerText = breakdown.CMDI || 0;
        const travEl = document.getElementById('count-traversal');
        if (travEl) travEl.innerText = breakdown.PATH_TRAVERSAL || 0;

        if (threatChartInstance) {
            const otherCount = (breakdown.RCE_JNDI || 0) + (breakdown.RATE_LIMIT || 0) + (breakdown.IP_BLOCKLIST || 0);
            threatChartInstance.data.datasets[0].data = [
                breakdown.SQLI || 0,
                breakdown.XSS || 0,
                breakdown.SSRF || 0,
                breakdown.CMDI || 0,
                breakdown.PATH_TRAVERSAL || 0,
                otherCount
            ];
            threatChartInstance.update();
        }

        const slider = document.getElementById('threshold-slider');
        const sliderVal = document.getElementById('threshold-value');
        if (slider && sliderVal && data.block_threshold !== undefined) {
            slider.value = data.block_threshold;
            sliderVal.innerText = `${Math.round(data.block_threshold * 100)}%`;
        }

        updateModeUI(data.waf_mode);

        currentEvents = data.recent_events || [];
        renderOverviewTable(currentEvents.slice(0, 6));
        renderIncidentsTable(currentEvents);
    } catch (err) {
        console.warn('Metrics fetch error:', err);
    }
}

function updateModeUI(mode) {
    const btnBlock = document.getElementById('btn-mode-block');
    const btnMonitor = document.getElementById('btn-mode-monitor');
    const statusDot = document.getElementById('status-dot');
    const statusText = document.getElementById('status-text');

    if (mode === 'block') {
        btnBlock.className = 'px-3 py-1 rounded font-medium transition bg-rose-600 text-white shadow';
        btnMonitor.className = 'px-3 py-1 rounded font-medium transition text-gray-400 hover:text-white';
        statusDot.className = 'h-2.5 w-2.5 rounded-full bg-emerald-500 animate-pulse';
        statusText.innerText = 'Active Shielding (Block)';
    } else {
        btnMonitor.className = 'px-3 py-1 rounded font-medium transition bg-amber-600 text-white shadow';
        btnBlock.className = 'px-3 py-1 rounded font-medium transition text-gray-400 hover:text-white';
        statusDot.className = 'h-2.5 w-2.5 rounded-full bg-amber-500 animate-pulse';
        statusText.innerText = 'Monitor Mode (Log Only)';
    }
}

async function setWafMode(mode) {
    try {
        const res = await fetch('/api/waf/set_mode', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ mode })
        });
        if (res.ok) {
            updateModeUI(mode);
            refreshData();
        }
    } catch (e) {
        console.error(e);
    }
}

async function updateThreshold(val) {
    const num = parseFloat(val);
    document.getElementById('threshold-value').innerText = `${Math.round(num * 100)}%`;
    try {
        await fetch('/api/waf/set_threshold', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ threshold: num })
        });
    } catch (e) {
        console.error(e);
    }
}

function renderOverviewTable(events) {
    const tbody = document.getElementById('overview-recent-table');
    if (!tbody) return;

    if (!events || events.length === 0) {
        tbody.innerHTML = '<tr><td colspan="7" class="p-4 text-center text-gray-500">Awaiting inbound HTTP traffic...</td></tr>';
        return;
    }

    tbody.innerHTML = events.map(ev => {
        const isBlock = ev.verdict === 'BLOCK';
        const isSusp = ev.verdict === 'SUSPICIOUS';
        const badgeColor = isBlock
            ? 'bg-rose-500/20 text-rose-400 border-rose-500/30'
            : (isSusp ? 'bg-amber-500/20 text-amber-400 border-amber-500/30' : 'bg-emerald-500/20 text-emerald-400 border-emerald-500/30');
        const typeBadge = getTypeBadge(ev.attack_type);

        return `
            <tr class="hover:bg-gray-800/40 font-mono transition">
                <td class="p-3 text-gray-400">${(ev.timestamp || '').split(' ')[1] || ev.timestamp}</td>
                <td class="p-3 font-semibold text-gray-300">${escapeHtml(ev.incident_id)}</td>
                <td class="p-3 text-gray-400">${escapeHtml(ev.client_ip)}</td>
                <td class="p-3 font-sans"><span class="font-bold text-gray-200">${escapeHtml(ev.method)}</span> <span class="text-gray-400">${escapeHtml(ev.path)}</span></td>
                <td class="p-3 font-sans">${typeBadge}</td>
                <td class="p-3">${(ev.confidence * 100).toFixed(1)}%</td>
                <td class="p-3 font-sans">
                    <span class="px-2 py-0.5 rounded text-[11px] font-bold border ${badgeColor}">
                        ${escapeHtml(ev.verdict)}
                    </span>
                </td>
            </tr>
        `;
    }).join('');
}

function getTypeBadge(type) {
    switch (type) {
        case 'SQLI':
            return '<span class="px-2 py-0.5 rounded bg-amber-500/10 text-amber-400 border border-amber-500/30 text-[11px] font-bold">SQL Injection</span>';
        case 'XSS':
            return '<span class="px-2 py-0.5 rounded bg-purple-500/10 text-purple-400 border border-purple-500/30 text-[11px] font-bold">XSS</span>';
        case 'SSRF':
            return '<span class="px-2 py-0.5 rounded bg-rose-500/10 text-rose-400 border border-rose-500/30 text-[11px] font-bold">SSRF</span>';
        case 'CMDI':
            return '<span class="px-2 py-0.5 rounded bg-cyan-500/10 text-cyan-400 border border-cyan-500/30 text-[11px] font-bold">Cmd Injection</span>';
        case 'PATH_TRAVERSAL':
            return '<span class="px-2 py-0.5 rounded bg-pink-500/10 text-pink-400 border border-pink-500/30 text-[11px] font-bold">Path Traversal</span>';
        case 'RCE_JNDI':
            return '<span class="px-2 py-0.5 rounded bg-red-500/10 text-red-400 border border-red-500/30 text-[11px] font-bold">Virtual Patch</span>';
        case 'RATE_LIMIT':
            return '<span class="px-2 py-0.5 rounded bg-orange-500/10 text-orange-400 border border-orange-500/30 text-[11px] font-bold">Rate Limit</span>';
        case 'IP_BLOCKLIST':
            return '<span class="px-2 py-0.5 rounded bg-slate-500/10 text-slate-300 border border-slate-500/30 text-[11px] font-bold">IP Blocked</span>';
        default:
            return '<span class="px-2 py-0.5 rounded bg-emerald-500/10 text-emerald-400 border border-emerald-500/30 text-[11px] font-bold">Benign</span>';
    }
}

function renderIncidentsTable(events) {
    const tbody = document.getElementById('incidents-full-table');
    if (!tbody) return;

    const filterVal = document.getElementById('feed-filter').value;
    let filtered = events;

    if (filterVal === 'BLOCK') filtered = events.filter(e => e.verdict === 'BLOCK');
    else if (filterVal === 'ALLOW') filtered = events.filter(e => e.verdict === 'ALLOW');
    else if (['SQLI', 'XSS', 'SSRF', 'CMDI', 'PATH_TRAVERSAL'].includes(filterVal)) {
        filtered = events.filter(e => e.attack_type === filterVal);
    }

    if (filtered.length === 0) {
        tbody.innerHTML = '<tr><td colspan="8" class="p-6 text-center text-gray-500">No events matching filter.</td></tr>';
        return;
    }

    tbody.innerHTML = filtered.map((ev) => {
        const origIdx = currentEvents.indexOf(ev);
        const isBlock = ev.verdict === 'BLOCK';
        const badgeColor = isBlock ? 'bg-rose-500/20 text-rose-400 border-rose-500/30' : 'bg-emerald-500/20 text-emerald-400 border-emerald-500/30';
        const payloadPreview = ev.payload ? (ev.payload.length > 35 ? ev.payload.substring(0, 35) + '...' : ev.payload) : '';

        return `
            <tr class="hover:bg-gray-800/50 font-mono transition">
                <td class="p-3 text-gray-400">${escapeHtml(ev.timestamp)}</td>
                <td class="p-3 text-indigo-400 font-semibold">${escapeHtml(ev.incident_id)}</td>
                <td class="p-3 text-gray-300">${escapeHtml(ev.client_ip)}</td>
                <td class="p-3 font-sans"><span class="font-bold text-gray-200">${escapeHtml(ev.method)}</span> ${escapeHtml(ev.path)}</td>
                <td class="p-3 text-gray-400 font-sans">${escapeHtml(ev.location)}</td>
                <td class="p-3 text-gray-300 max-w-xs truncate">${payloadPreview ? escapeHtml(payloadPreview) : '<span class="text-gray-600">None</span>'}</td>
                <td class="p-3 font-sans">
                    <span class="px-2 py-0.5 rounded text-[11px] font-bold border ${badgeColor}">
                        ${escapeHtml(ev.verdict)}
                    </span>
                </td>
                <td class="p-3 font-sans">
                    <button onclick="openIncidentModal(${origIdx})" class="text-indigo-400 hover:text-indigo-300 text-xs font-semibold underline">
                        Inspect
                    </button>
                </td>
            </tr>
        `;
    }).join('');
}

function filterIncidentLog() {
    renderIncidentsTable(currentEvents);
}

function openIncidentModal(idx) {
    const ev = currentEvents[idx];
    if (!ev) return;

    document.getElementById('modal-incident-id').innerText = `ID: ${ev.incident_id} • ${ev.timestamp}`;
    document.getElementById('modal-ip').innerText = ev.client_ip;
    document.getElementById('modal-target').innerText = `${ev.method} ${ev.path}`;
    document.getElementById('modal-threat').innerText = ev.attack_type;
    document.getElementById('modal-conf').innerText = `${(ev.confidence * 100).toFixed(1)}%`;
    document.getElementById('modal-location').innerText = ev.location;
    document.getElementById('modal-latency').innerText = `${ev.latency_ms.toFixed(2)} ms`;
    document.getElementById('modal-payload').innerText = ev.payload || '(Empty)';
    document.getElementById('modal-normalized').innerText = ev.normalized_payload || '(Same)';
    document.getElementById('modal-explanation').innerText = ev.explanation;

    document.getElementById('incident-modal').classList.remove('hidden');
}

function closeIncidentModal() {
    document.getElementById('incident-modal').classList.add('hidden');
}

function loadSample(payload) {
    document.getElementById('sandbox-input').value = payload;
    analyzeSandboxPayload();
}

async function analyzeSandboxPayload() {
    const input = document.getElementById('sandbox-input').value.trim();
    if (!input) return;

    try {
        const res = await fetch('/api/waf/analyze', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ payload: input, location: 'sandbox_input' })
        });
        const data = await res.json();
        const a = data.analysis || data;

        const resultContainer = document.getElementById('sandbox-result');
        resultContainer.classList.remove('hidden');

        const banner = document.getElementById('result-banner');
        const iconBox = document.getElementById('result-icon-box');
        const verdictEl = document.getElementById('result-verdict');
        const classBadge = document.getElementById('result-class-badge');
        const expEl = document.getElementById('result-explanation');
        const latencyEl = document.getElementById('result-latency');
        const normEl = document.getElementById('result-normalized-preview');

        latencyEl.innerText = `${a.latency_ms.toFixed(2)} ms`;
        expEl.innerText = a.explanation;
        if (normEl) normEl.innerText = a.normalized_text || input;

        if (a.verdict === 'BLOCK') {
            banner.className = 'rounded-xl p-5 border bg-rose-950/40 border-rose-600/40 glow-red flex items-center justify-between transition-all';
            iconBox.className = 'h-12 w-12 rounded-xl flex items-center justify-center text-2xl bg-rose-600/20 text-rose-400';
            iconBox.innerHTML = '<i class="fa-solid fa-shield-xmark"></i>';
            verdictEl.innerText = 'BLOCK - THREAT DETECTED';
            verdictEl.className = 'text-xl font-extrabold uppercase text-rose-400';
            classBadge.innerText = a.predicted_class;
            classBadge.className = 'px-3 py-0.5 rounded-full text-xs font-bold uppercase tracking-wider bg-rose-500/20 text-rose-300 border border-rose-500/30';
        } else if (a.verdict === 'SUSPICIOUS') {
            banner.className = 'rounded-xl p-5 border bg-amber-950/40 border-amber-600/40 flex items-center justify-between transition-all';
            iconBox.className = 'h-12 w-12 rounded-xl flex items-center justify-center text-2xl bg-amber-600/20 text-amber-400';
            iconBox.innerHTML = '<i class="fa-solid fa-triangle-exclamation"></i>';
            verdictEl.innerText = 'SUSPICIOUS - FLAGGED';
            verdictEl.className = 'text-xl font-extrabold uppercase text-amber-400';
            classBadge.innerText = a.predicted_class;
            classBadge.className = 'px-3 py-0.5 rounded-full text-xs font-bold uppercase tracking-wider bg-amber-500/20 text-amber-300 border border-amber-500/30';
        } else {
            banner.className = 'rounded-xl p-5 border bg-emerald-950/40 border-emerald-600/40 glow-green flex items-center justify-between transition-all';
            iconBox.className = 'h-12 w-12 rounded-xl flex items-center justify-center text-2xl bg-emerald-600/20 text-emerald-400';
            iconBox.innerHTML = '<i class="fa-solid fa-circle-check"></i>';
            verdictEl.innerText = 'ALLOW - CLEAN TRAFFIC';
            verdictEl.className = 'text-xl font-extrabold uppercase text-emerald-400';
            classBadge.innerText = 'BENIGN';
            classBadge.className = 'px-3 py-0.5 rounded-full text-xs font-bold uppercase tracking-wider bg-emerald-500/20 text-emerald-300 border border-emerald-500/30';
        }

        const probs = a.probabilities || {};
        const colors = {
            BENIGN: 'bg-emerald-500',
            SQLI: 'bg-amber-500',
            XSS: 'bg-purple-500',
            SSRF: 'bg-rose-500',
            CMDI: 'bg-cyan-500',
            PATH_TRAVERSAL: 'bg-pink-500'
        };

        const probContainer = document.getElementById('result-prob-bars');
        probContainer.innerHTML = Object.entries(probs).map(([cls, prob]) => {
            const pct = (prob * 100).toFixed(1);
            return `
                <div>
                    <div class="flex justify-between text-xs mb-1">
                        <span class="font-medium text-gray-300">${escapeHtml(cls)}</span>
                        <span class="font-mono text-gray-400">${pct}%</span>
                    </div>
                    <div class="w-full bg-gray-950 rounded-full h-2 overflow-hidden border border-gray-800">
                        <div class="${colors[cls] || 'bg-indigo-500'} h-2 rounded-full transition-all duration-500" style="width: ${pct}%"></div>
                    </div>
                </div>
            `;
        }).join('');

        const feats = a.features || {};
        const featContainer = document.getElementById('result-features-grid');
        featContainer.innerHTML = `
            <div class="p-2.5 bg-gray-950 rounded-lg border border-gray-800">
                <span class="text-gray-500 block">Shannon Entropy</span>
                <span class="text-gray-200 font-mono font-bold">${feats.entropy ? feats.entropy.toFixed(3) : '0.000'}</span>
            </div>
            <div class="p-2.5 bg-gray-950 rounded-lg border border-gray-800">
                <span class="text-gray-500 block">Special Char Ratio</span>
                <span class="text-gray-200 font-mono font-bold">${feats.special_char_ratio ? (feats.special_char_ratio * 100).toFixed(1) + '%' : '0.0%'}</span>
            </div>
            <div class="p-2.5 bg-gray-950 rounded-lg border border-gray-800">
                <span class="text-gray-500 block">SQL Keyword Hits</span>
                <span class="text-amber-400 font-mono font-bold">${feats.sql_keyword_count || 0}</span>
            </div>
            <div class="p-2.5 bg-gray-950 rounded-lg border border-gray-800">
                <span class="text-gray-500 block">XSS Tag / Event Hits</span>
                <span class="text-purple-400 font-mono font-bold">${feats.xss_keyword_count || 0}</span>
            </div>
            <div class="p-2.5 bg-gray-950 rounded-lg border border-gray-800">
                <span class="text-gray-500 block">SSRF / IP Hits</span>
                <span class="text-rose-400 font-mono font-bold">${feats.ssrf_keyword_count || 0}</span>
            </div>
            <div class="p-2.5 bg-gray-950 rounded-lg border border-gray-800">
                <span class="text-gray-500 block">CMDI / Traversal Hits</span>
                <span class="text-cyan-400 font-mono font-bold">${(feats.cmdi_keyword_count || 0) + (feats.traversal_keyword_count || 0)}</span>
            </div>
        `;
    } catch (e) {
        console.error(e);
    }
}

async function fetchModelInfo() {
    try {
        const res = await fetch('/api/waf/model_info');
        if (!res.ok) return;
        const meta = await res.json();
        if (meta.metrics) {
            document.getElementById('model-accuracy').innerText = `${(meta.metrics.accuracy * 100).toFixed(1)}%`;
            document.getElementById('model-f1').innerText = meta.metrics.f1_score.toFixed(3);
            document.getElementById('model-latency-spec').innerText = `${meta.metrics.inference_latency_ms.toFixed(2)} ms`;
            document.getElementById('model-samples').innerText = (meta.metrics.training_samples + meta.metrics.test_samples).toLocaleString();
        }

        if (meta.confusion_matrix) {
            const cm = meta.confusion_matrix.matrix;
            const classes = meta.confusion_matrix.classes;
            const cmHeader = document.getElementById('confusion-matrix-header');
            if (cmHeader) {
                cmHeader.innerHTML = `<th class="p-2 text-left">Actual \\ Pred</th>` +
                    classes.map(c => `<th class="p-2 text-indigo-300">${escapeHtml(c)}</th>`).join('');
            }
            const cmBody = document.getElementById('confusion-matrix-body');
            cmBody.innerHTML = cm.map((row, i) => `
                <tr>
                    <td class="p-2 text-left font-bold text-gray-300">${escapeHtml(classes[i])}</td>
                    ${row.map((val, j) => {
                        const isDiag = i === j;
                        const bg = isDiag ? 'bg-emerald-500/10 text-emerald-400 font-bold' : (val > 0 ? 'bg-rose-500/10 text-rose-400' : 'text-gray-500');
                        return `<td class="p-2 ${bg}">${val}</td>`;
                    }).join('')}
                </tr>
            `).join('');
        }

        if (meta.model_benchmarks) {
            const benchBody = document.getElementById('model-benchmarks-body');
            if (benchBody) {
                benchBody.innerHTML = meta.model_benchmarks.map(b => {
                    const isSelected = b.model === meta.selected_model;
                    return `
                        <tr class="${isSelected ? 'bg-indigo-500/10' : ''}">
                            <td class="p-2 font-semibold text-gray-200">${escapeHtml(b.model)} ${isSelected ? '<span class="ml-1 text-[10px] px-1.5 py-0.5 rounded bg-indigo-500/30 text-indigo-300">ACTIVE</span>' : ''}</td>
                            <td class="p-2 text-emerald-400 font-mono">${(b.accuracy * 100).toFixed(2)}%</td>
                            <td class="p-2 text-indigo-300 font-mono">${b.weighted_f1.toFixed(4)}</td>
                            <td class="p-2 text-gray-300 font-mono">${b.inference_latency_ms.toFixed(3)} ms</td>
                            <td class="p-2 text-gray-400 font-mono">${b.train_time_sec.toFixed(2)} s</td>
                        </tr>
                    `;
                }).join('');
            }
        }
    } catch (e) {
        console.error(e);
    }
}

async function triggerSimulation() {
    try {
        const res = await fetch('/api/waf/simulate', { method: 'POST' });
        if (res.ok) {
            await refreshData();
        }
    } catch (e) {
        console.error(e);
    }
}

function escapeHtml(str) {
    if (!str) return '';
    return String(str)
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#039;');
}
