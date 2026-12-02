// ============================================================================
// Mech-Manager (:12010) — Industrial Fleet Orchestrator, WireGuard (mech0)
// Trust Broker, Topographical Variable Map & Cartridge Snapshot Vault UI
// Zero Live-Loop Runtime Dependency — Pure Peer-to-Peer Fleet Control Plane
// ============================================================================

let g_state = null;
let g_activeTab = 'tab-fleet';
let g_roleFilter = 'ALL';
let g_selectedOtaJobId = null;
let g_activeInspectorUuid = null;
let g_inspectorBlackboxCache = {};
let g_pollTimer = null;

function esc(val) {
    if (val === null || val === undefined) return '';
    return String(val)
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#39;');
}

// Strict http:// URL builder for edge PLC / HMI links ([CRIT-03])
function safeNodeHttpUrl(ip, port, fallbackPort = 12000) {
    const cleanIp = String(ip || '').trim();
    if (!/^\d{1,3}(\.\d{1,3}){3}$/.test(cleanIp)) return '#';
    const octets = cleanIp.split('.').map(Number);
    if (octets.some(o => Number.isNaN(o) || o < 0 || o > 255)) return '#';
    const numPort = Number(port) || fallbackPort;
    const validPort = (Number.isInteger(numPort) && numPort >= 1 && numPort <= 65535) ? numPort : fallbackPort;
    return `http://${cleanIp}:${validPort}`;
}

function hasActiveInputInside(containerEl) {
    if (!containerEl || !document.activeElement) return false;
    if (!containerEl.contains(document.activeElement)) return false;
    const tag = (document.activeElement.tagName || '').toUpperCase();
    return tag === 'INPUT' || tag === 'SELECT' || tag === 'TEXTAREA';
}

// Non-destructive <select> synchronizer so 4s live polls never clobber open dropdowns ([HIGH-06])
function syncSelectOptions(selectEl, optionObjects, preferredValue = null, fallbackIndex = 0) {
    if (!selectEl) return;
    const sig = optionObjects.map(o => `${o.value}\u0001${o.label}`).join('\u0002');
    const prevVal = preferredValue !== null && preferredValue !== undefined ? preferredValue : selectEl.value;
    if (selectEl.dataset.optSignature !== sig) {
        selectEl.innerHTML = optionObjects
            .map(o => `<option value="${esc(o.value)}">${esc(o.label)}</option>`)
            .join('');
        selectEl.dataset.optSignature = sig;
        if (prevVal && optionObjects.some(o => String(o.value) === String(prevVal))) {
            selectEl.value = prevVal;
        } else if (optionObjects.length > fallbackIndex) {
            selectEl.selectedIndex = fallbackIndex;
        }
    } else if (preferredValue !== null && preferredValue !== undefined && optionObjects.some(o => String(o.value) === String(preferredValue))) {
        selectEl.value = preferredValue;
    }
}

function extractApiError(res, fallbackMsg = 'Request failed') {
    if (!res) return fallbackMsg;
    if (typeof res.error === 'string' && res.error.length > 0) return res.error;
    if (res.response && typeof res.response === 'object' && typeof res.response.error === 'string') {
        return res.response.error;
    }
    if (typeof res.response === 'string' && res.response.length > 0) return res.response;
    return fallbackMsg;
}

function isLoopbackBrowserHost() {
    const h = (window.location.hostname || '').toLowerCase();
    return h === 'localhost' || h === '127.0.0.1' || h === '[::1]' || h === '::1';
}

function toast(msg, type = 'ok') {
    const wrap = document.getElementById('toast-container');
    if (!wrap) return;
    const el = document.createElement('div');
    el.className = 'toast' + (type === 'err' ? ' err' : '');
    el.textContent = msg;
    wrap.appendChild(el);
    setTimeout(() => {
        if (el.parentNode) el.parentNode.removeChild(el);
    }, 4200);
}

async function apiCall(path, method = 'GET', bodyObj = null) {
    const opts = {
        method,
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json' }
    };
    if (bodyObj !== null && method !== 'GET') {
        opts.body = JSON.stringify(bodyObj);
    }
    const resp = await fetch(path, opts);
    let data = {};
    try {
        data = await resp.json();
    } catch (_) {
        data = { ok: false, error: `HTTP ${resp.status}` };
    }
    if (resp.status === 401 && path !== '/api/auth/login') {
        openLoginModal(data.error || 'Session expired or administrator login required.');
        throw new Error(data.error || 'Authentication required (401)');
    }
    if (data && data.state) {
        g_state = data.state;
        renderAll(true);
    } else if (data && data.ok && Array.isArray(data.nodes) && data.kpi) {
        g_state = data;
        renderAll(true);
    }
    return data;
}

function openLoginModal(errMsg = '') {
    const modal = document.getElementById('login-modal');
    const banner = document.getElementById('login-error-banner');
    if (banner) banner.textContent = errMsg || '';
    if (modal && !modal.classList.contains('open')) {
        modal.classList.add('open');
        const inp = document.getElementById('login-password-input');
        if (inp) {
            inp.value = '';
            setTimeout(() => inp.focus(), 50);
        }
    }
}

function closeLoginModal() {
    const modal = document.getElementById('login-modal');
    if (modal) modal.classList.remove('open');
    const banner = document.getElementById('login-error-banner');
    if (banner) banner.textContent = '';
}

async function submitManagerLogin() {
    const inp = document.getElementById('login-password-input');
    const banner = document.getElementById('login-error-banner');
    const password = inp ? inp.value : '';
    if (!password) {
        if (banner) banner.textContent = 'Please enter the administrator password.';
        return;
    }
    try {
        const resp = await fetch('/api/auth/login', {
            method: 'POST',
            credentials: 'same-origin',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ password })
        });
        const data = await resp.json();
        if (resp.ok && data.ok) {
            closeLoginModal();
            toast('Signed in to Mech-Manager.');
            await fetchState();
        } else {
            if (banner) banner.textContent = data.error || `Login rejected (${resp.status})`;
        }
    } catch (e) {
        if (banner) banner.textContent = 'Login error: ' + e.message;
    }
}

async function logoutManager() {
    try {
        await fetch('/api/auth/logout', {
            method: 'POST',
            credentials: 'same-origin',
            headers: { 'Content-Type': 'application/json' },
            body: '{}'
        });
        toast('Signed out of Mech-Manager.');
        const statusResp = await fetch('/api/auth/status', { credentials: 'same-origin' });
        const st = await statusResp.json();
        if (st.require_ui_login && !st.authenticated) {
            openLoginModal('Signed out. Enter administrator password to continue.');
        }
    } catch (e) {
        toast('Logout error: ' + e.message, 'err');
    }
}

function openSettingsModal() {
    const modal = document.getElementById('settings-modal');
    if (!modal) return;
    if (g_state) {
        const reqCb = document.getElementById('settings-require-login');
        const passBadge = document.getElementById('settings-pass-badge');
        const mgrUrl = document.getElementById('settings-manager-url');
        const fgUrl = document.getElementById('settings-forgejo-url');
        const lanSub = document.getElementById('settings-lan-subnet');
        const autoSync = document.getElementById('settings-auto-sync');
        const passInp = document.getElementById('settings-admin-password');
        if (reqCb) reqCb.checked = !!g_state.require_ui_login;
        if (passBadge) {
            passBadge.textContent = g_state.password_configured ? 'PASSWORD CONFIGURED' : 'NO PASSWORD SET';
            passBadge.className = 'badge ' + (g_state.password_configured ? 'badge-emerald' : 'badge-amber');
        }
        if (mgrUrl) mgrUrl.value = g_state.manager_url || '';
        if (fgUrl) fgUrl.value = g_state.forgejo_url || '';
        if (lanSub) lanSub.value = g_state.lan_subnet || g_state.detected_lan_subnet || '';
        if (autoSync) autoSync.checked = g_state.auto_sync_peers !== false;
        if (passInp) passInp.value = '';
    }
    modal.classList.add('open');
}

function closeSettingsModal() {
    const modal = document.getElementById('settings-modal');
    if (modal) modal.classList.remove('open');
}

async function saveManagerSettings() {
    const reqLogin = document.getElementById('settings-require-login').checked;
    const newPass = document.getElementById('settings-admin-password').value;
    const managerUrl = document.getElementById('settings-manager-url').value.trim();
    const forgejoUrl = document.getElementById('settings-forgejo-url').value.trim();
    const lanSubnet = document.getElementById('settings-lan-subnet').value.trim();
    const autoSync = document.getElementById('settings-auto-sync').checked;

    if (newPass.length > 0 && newPass.length < 10) {
        toast('Administrator password must be at least 10 characters.', 'err');
        return;
    }
    const payload = {
        require_ui_login: reqLogin ? '1' : '0',
        manager_url: managerUrl,
        forgejo_url: forgejoUrl,
        lan_subnet: lanSubnet,
        auto_sync_peers: autoSync
    };
    if (newPass.length >= 10) {
        payload.admin_password = newPass;
    }
    try {
        const res = await apiCall('/api/settings/update', 'POST', payload);
        if (res.ok) {
            toast('Control-Plane security & settings saved.');
            closeSettingsModal();
        } else {
            toast('Settings update rejected: ' + (res.error || 'Invalid configuration'), 'err');
        }
    } catch (e) {
        toast('Settings error: ' + e.message, 'err');
    }
}

function switchTab(tabId) {
    g_activeTab = tabId;
    document.querySelectorAll('.nav-tab').forEach(btn => {
        btn.classList.toggle('active', btn.getAttribute('data-tab') === tabId);
    });
    document.querySelectorAll('.tab-pane').forEach(pane => {
        pane.classList.toggle('active', pane.id === tabId);
    });
}

function setRoleFilter(role) {
    g_roleFilter = role;
    document.querySelectorAll('.role-pill').forEach(btn => {
        btn.classList.toggle('active', btn.getAttribute('data-role') === role);
    });
    renderFleetTab();
}

function formatUptime(sec) {
    const s = Math.floor(Number(sec) || 0);
    if (s <= 0) return '--';
    const d = Math.floor(s / 86400);
    const h = Math.floor((s % 86400) / 3600);
    const m = Math.floor((s % 3600) / 60);
    if (d > 0) return `${d}d ${h}h ${m}m`;
    if (h > 0) return `${h}h ${m}m`;
    return `${m}m ${s % 60}s`;
}

function roleBadgeHtml(role) {
    const r = (role || 'edge_node').toLowerCase();
    if (r === 'server_node') return `<span class="badge badge-purple">SERVER / DEV</span>`;
    if (r === 'plc_controller') return `<span class="badge badge-emerald">PLC CONTROLLER</span>`;
    if (r === 'hmi_deck') return `<span class="badge badge-cyan">HMI DECK</span>`;
    return `<span class="badge badge-amber">EDGE GATEWAY</span>`;
}

function roleLabelText(role) {
    const r = (role || 'edge_node').toLowerCase();
    if (r === 'server_node') return 'Primary Server / Build Host';
    if (r === 'plc_controller') return 'Field PLC / Controller';
    if (r === 'hmi_deck') return 'HMI Command Deck';
    return 'Edge Gateway / Remote I/O';
}

function getMeshCarrierNic(node) {
    const nics = node.nics || [];
    for (const nic of nics) {
        if ((nic.port_role || '').toUpperCase() === 'MESH_CARRIER') {
            return `${nic.name} (${nic.ipv4_cidr || nic.ipv4 || node.ip_address}):${node.wg_listen_port || 51820}`;
        }
    }
    if (nics.length > 0) {
        return `${nics[0].name} (${nics[0].ipv4_cidr || nics[0].ipv4 || node.ip_address}):${node.wg_listen_port || 51820}`;
    }
    return `${node.ip_address}:${node.wg_listen_port || 51820}`;
}

async function fetchState() {
    try {
        const res = await fetch('/api/state', { credentials: 'same-origin' });
        if (res.status === 401) {
            openLoginModal('Administrator login required.');
            return;
        }
        const data = await res.json();
        if (data && data.ok) {
            closeLoginModal();
            g_state = data;
            const logoutBtn = document.getElementById('btn-mgr-logout');
            if (logoutBtn) {
                logoutBtn.style.display = (data.require_ui_login || !isLoopbackBrowserHost()) ? 'inline-flex' : 'none';
            }
            renderAll(false);
        }
    } catch (e) {
        console.error('State poll error:', e);
    }
}

async function refreshNow() {
    toast('Polling all Mech Studio fleet nodes over :12000...');
    try {
        await apiCall('/api/fleet/poll', 'POST', {});
        toast('Fleet telemetry refreshed.');
    } catch (e) {
        toast('Poll failed: ' + e.message, 'err');
    }
}

function renderAll(forceRender = false) {
    if (!g_state) return;
    renderHeaderKpis();
    renderFleetTab();
    renderTrustTab(forceRender);
    renderVaultTab(forceRender);
    renderOtaTab();
    renderScanModalNodes();
    if (g_activeInspectorUuid) {
        renderInspectorModalContent(g_activeInspectorUuid, forceRender);
    }
}

function renderHeaderKpis() {
    const kpi = g_state.kpi || {};
    const elOnline = document.getElementById('kpi-online');
    const elEnrolled = document.getElementById('kpi-enrolled');
    const elPub = document.getElementById('kpi-pub');
    const elSnaps = document.getElementById('kpi-snaps');
    const elGit = document.getElementById('kpi-git');

    if (elOnline) {
        elOnline.textContent = `${kpi.online_nodes || 0} / ${kpi.total_nodes || 0} ONLINE`;
        elOnline.style.color = (kpi.online_nodes === kpi.total_nodes && kpi.total_nodes > 0)
            ? 'var(--emerald)' : 'var(--amber)';
    }
    if (elEnrolled) {
        elEnrolled.textContent = `${kpi.approved_wg_nodes || 0} / ${kpi.total_nodes || 0} APPROVED`;
    }
    if (elPub) {
        elPub.textContent = `${kpi.published_globals_count || 0} TAGS / ${kpi.published_rpc_count || 0} RPC`;
    }
    if (elSnaps) {
        elSnaps.textContent = `${kpi.snapshots_count || 0} SAVED`;
    }
    if (elGit) {
        const commit = kpi.reference_commit || '--';
        const drift = kpi.drifted_nodes_count || 0;
        elGit.textContent = drift > 0 ? `${commit} (${drift} DRIFT)` : commit;
        elGit.style.color = drift > 0 ? 'var(--amber)' : 'var(--emerald)';
    }
}

// ============================================================================
// TAB 1: FLEET COMMAND MATRIX (COMPACT CARDS + TELEMETRY TABLE)
// ============================================================================
function renderFleetTab() {
    const allNodes = g_state.nodes || [];
    const filteredNodes = allNodes.filter(n => {
        if (g_roleFilter === 'ALL') return true;
        return (n.fleet_role || '').toLowerCase() === g_roleFilter.toLowerCase();
    });

    const summaryEl = document.getElementById('fleet-count-summary');
    if (summaryEl) {
        summaryEl.textContent = g_roleFilter === 'ALL'
            ? `Showing all ${filteredNodes.length} fleet nodes`
            : `Showing ${filteredNodes.length} of ${allNodes.length} nodes (${g_roleFilter})`;
    }

    const cardsGrid = document.getElementById('fleet-cards-grid');
    if (cardsGrid) {
        cardsGrid.innerHTML = filteredNodes.map(n => {
            const studioUrl = safeNodeHttpUrl(n.ip_address, n.port, 12000);
            const hmiUrl = safeNodeHttpUrl(n.ip_address, n.hmi_port, 12001);
            const portNum = Number(n.port) || 12000;
            const statusDot = n.online ? `<span class="dot dot-online"></span>` : `<span class="dot dot-offline"></span>`;
            const plcBadge = !n.online
                ? `<span class="badge badge-red">OFFLINE</span>`
                : (n.plc_running
                    ? `<span class="badge badge-emerald">PLC RUN</span>`
                    : `<span class="badge badge-amber">PLC PAUSE</span>`);
            const wgBadge = n.approval_status === 'REVOKED'
                ? `<span class="badge badge-red">mech0 REVOKED</span>`
                : `<span class="wg-pill">mech0 ${esc(n.wg_ip || '10.77.0.x')}</span>`;
            const keyswitchAction = n.plc_running ? 'pause' : 'run';
            const keyswitchLabel = n.plc_running ? '⏸ PAUSE' : '▶ RUN';
            const keyswitchBtnClass = n.plc_running ? 'btn-amber' : 'btn-emerald';

            return `
            <div class="node-card ${n.online ? '' : 'offline'}">
                <div class="node-card-head">
                    <div>
                        <div class="node-title">
                            ${statusDot}
                            <span>${esc(n.hostname)}</span>
                            ${roleBadgeHtml(n.fleet_role)}
                        </div>
                        <div class="node-ip-line">
                            <span>LAN ${esc(n.ip_address)}:${portNum}</span>
                            ${wgBadge}
                        </div>
                    </div>
                    <div style="text-align: right; display: flex; flex-direction: column; gap: 4px; align-items: flex-end;">
                        ${plcBadge}
                        <span class="badge badge-muted">${esc(n.hal_profile || 'GENERIC_LINUX_X86')}</span>
                    </div>
                </div>

                <div class="node-telemetry-strip">
                    <div class="tele-cell">
                        <span class="tele-lbl">Scan Time</span>
                        <span class="tele-val" style="color:var(--cyan);">${n.online ? (Number(n.scan_time_us || 0) + ' µs') : '--'}</span>
                    </div>
                    <div class="tele-cell">
                        <span class="tele-lbl">Loop Ticks</span>
                        <span class="tele-val">${n.online ? Number(n.loop_ticks || 0).toLocaleString() : '--'}</span>
                    </div>
                    <div class="tele-cell">
                        <span class="tele-lbl">FB / GVL / DEV</span>
                        <span class="tele-val">${Number(n.blocks_count || 0)} / ${Number(n.globals_count || 0)} / ${Number(n.devices_count || 0)}</span>
                    </div>
                    <div class="tele-cell">
                        <span class="tele-lbl">Git / SHA</span>
                        <span class="tele-val" style="color:var(--emerald);">${esc(n.git_commit || '--')}</span>
                    </div>
                </div>

                <div class="node-actions">
                    <div class="toolbar-row" style="gap: 5px;">
                        <button class="btn btn-sm ${keyswitchBtnClass}" data-action="plc-control" data-uuid="${esc(n.node_uuid)}" data-plc-action="${esc(keyswitchAction)}" title="Toggle Remote PLC Runtime">
                            ${keyswitchLabel}
                        </button>
                        <button class="btn btn-sm btn-cyan" data-action="open-inspector" data-uuid="${esc(n.node_uuid)}">
                            &#x1F50D; Inspect / I/O
                        </button>
                    </div>
                    <div class="toolbar-row" style="gap: 5px;">
                        <a class="btn btn-sm" href="${esc(studioUrl)}" target="_blank" rel="noopener noreferrer">:12000 Studio &#x2197;</a>
                        <a class="btn btn-sm" href="${esc(hmiUrl)}" target="_blank" rel="noopener noreferrer">:12001 HMI &#x2197;</a>
                    </div>
                </div>
            </div>`;
        }).join('');
    }

    const tbody = document.getElementById('fleet-matrix-tbody');
    if (tbody) {
        tbody.innerHTML = filteredNodes.map(n => {
            const studioUrl = safeNodeHttpUrl(n.ip_address, n.port, 12000);
            const hmiUrl = safeNodeHttpUrl(n.ip_address, n.hmi_port, 12001);
            const portNum = Number(n.port) || 12000;
            const scanUs = Number(n.scan_time_us || 0);
            const statusHtml = n.online
                ? `<span class="badge badge-emerald">ONLINE</span>`
                : `<span class="badge badge-red">OFFLINE</span>`;
            const plcHtml = !n.online
                ? `<span class="badge badge-muted">--</span>`
                : (n.plc_running
                    ? `<span class="badge badge-emerald">RUN</span> <span class="mono-dim">${scanUs} µs</span>`
                    : `<span class="badge badge-amber">PAUSE</span> <span class="mono-dim">${scanUs} µs</span>`);
            const keyAction = n.plc_running ? 'pause' : 'run';
            const keyLabel = n.plc_running ? 'Pause' : 'Run';

            return `
            <tr>
                <td>${statusHtml}</td>
                <td style="font-weight:700;color:var(--text-primary);">${esc(n.hostname)}</td>
                <td>
                    <div>${esc(n.ip_address)}:${portNum}</div>
                    <div class="mono-dim" style="color:var(--cyan);">mech0: ${esc(n.wg_ip || '10.77.0.x')}</div>
                </td>
                <td>${roleBadgeHtml(n.fleet_role)}</td>
                <td><span class="badge badge-cyan">${esc(n.hal_profile || 'GENERIC_LINUX_X86')}</span></td>
                <td>${plcHtml}</td>
                <td>${Number(n.loop_ticks || 0).toLocaleString()} <span class="mono-dim">(${formatUptime(n.uptime_sec)})</span></td>
                <td>${Number(n.blocks_count || 0)} / ${Number(n.globals_count || 0)} / ${Number(n.devices_count || 0)}</td>
                <td><span class="badge badge-emerald">${esc(n.git_commit || '--')}</span></td>
                <td class="mono-dim">${esc((n.cartridge_sha256 || '').slice(0, 12))}</td>
                <td>
                    <div class="toolbar-row" style="gap: 5px;">
                        <button class="btn btn-sm ${n.plc_running ? 'btn-amber' : 'btn-emerald'}" data-action="plc-control" data-uuid="${esc(n.node_uuid)}" data-plc-action="${esc(keyAction)}">${keyLabel}</button>
                        <button class="btn btn-sm btn-cyan" data-action="open-inspector" data-uuid="${esc(n.node_uuid)}">Inspect / I/O</button>
                        <a class="btn btn-sm" href="${esc(studioUrl)}" target="_blank" rel="noopener noreferrer">:12000</a>
                        <a class="btn btn-sm" href="${esc(hmiUrl)}" target="_blank" rel="noopener noreferrer">:12001</a>
                    </div>
                </td>
            </tr>`;
        }).join('');
    }
}

async function controlPlc(nodeUuid, action) {
    toast(`Sending PLC '${action.toUpperCase()}' command to ${nodeUuid}...`);
    try {
        const res = await apiCall('/api/fleet/plc_control', 'POST', {
            target: nodeUuid,
            action: action
        });
        if (res.ok) {
            toast(`Node ${res.hostname || nodeUuid}: PLC is now ${res.plc_running ? 'RUNNING' : 'PAUSED'}.`);
        } else {
            toast(`PLC control failed: ${res.error || 'Unknown error'}`, 'err');
        }
    } catch (e) {
        toast('PLC control error: ' + e.message, 'err');
    }
}

async function deleteNode(nodeUuid, hostname) {
    const label = hostname || nodeUuid;
    if (!confirm(`Remove node "${label}" (${nodeUuid}) from Mech-Manager inventory?`)) return;
    try {
        await apiCall('/api/fleet/node/delete', 'POST', { target: nodeUuid });
        if (g_activeInspectorUuid === nodeUuid) {
            closeInspectorModal();
        }
        toast(`Removed node ${label} from Mech-Manager inventory.`);
    } catch (e) {
        toast('Delete node failed: ' + e.message, 'err');
    }
}

// ============================================================================
// POP-OUT MODAL 1: LAN SUBNET SCANNER & NODE ENROLLMENT
// ============================================================================
function defaultHostLanPrefix() {
    if (g_state && g_state.lan_subnet) return g_state.lan_subnet;
    if (g_state && g_state.detected_lan_subnet) return g_state.detected_lan_subnet;
    return '10.77.0.';
}

function openScanModal() {
    const modal = document.getElementById('scan-modal');
    if (modal) {
        const inp = document.getElementById('scan-subnet');
        const pfx = defaultHostLanPrefix();
        if (inp && !inp.value.trim()) inp.value = pfx;
        const btnHost = document.getElementById('btn-preset-host-lan');
        if (btnHost) btnHost.textContent = `${pfx} (Host LAN)`;
        modal.classList.add('open');
        renderScanModalNodes();
    }
}

function closeScanModal() {
    const modal = document.getElementById('scan-modal');
    if (modal) modal.classList.remove('open');
}

function setDetectedLanPreset() {
    setSubnetPreset(defaultHostLanPrefix());
}

function setSubnetPreset(prefix) {
    const inp = document.getElementById('scan-subnet');
    if (inp) inp.value = prefix;
}

function renderScanModalNodes() {
    const tbody = document.getElementById('scan-modal-nodes-tbody');
    if (!tbody || !g_state) return;
    const nodes = g_state.nodes || [];
    tbody.innerHTML = nodes.map(n => `
        <tr>
            <td style="font-weight:700;">${esc(n.hostname)}</td>
            <td>${esc(n.ip_address)}:${Number(n.port) || 12000}</td>
            <td><span class="wg-pill">${esc(n.wg_ip || '10.77.0.x')}</span></td>
            <td>${roleBadgeHtml(n.fleet_role)}</td>
            <td><span class="badge badge-muted">${esc(n.hal_profile)}</span></td>
            <td>
                ${n.online ? `<span class="badge badge-emerald">ONLINE</span>` : `<span class="badge badge-red">OFFLINE</span>`}
                ${n.enrolled ? `<span class="badge badge-cyan">ENROLLED</span>` : `<span class="badge badge-amber">UNENROLLED</span>`}
            </td>
            <td>
                <div class="toolbar-row" style="gap:5px;">
                    <button class="btn btn-sm btn-emerald" data-action="enroll-node" data-uuid="${esc(n.node_uuid)}">Enroll</button>
                    <button class="btn btn-sm btn-cyan" data-action="scan-inspect-node" data-uuid="${esc(n.node_uuid)}">Inspect</button>
                    <button class="btn btn-sm btn-red" data-action="delete-node" data-uuid="${esc(n.node_uuid)}" data-hostname="${esc(n.hostname)}" title="Remove node">&#x2715;</button>
                </div>
            </td>
        </tr>
    `).join('');
}

async function triggerLanScan() {
    const subnet = document.getElementById('scan-subnet').value.trim() || defaultHostLanPrefix();
    const autoEnroll = document.getElementById('scan-auto-enroll').checked;
    const banner = document.getElementById('scan-status-banner');
    if (banner) {
        banner.textContent = `[SCANNING] Probing ${subnet}* on port :12000 using 32 parallel POSIX poll() threads...`;
    }
    toast(`Scanning ${subnet} on port 12000...`);
    try {
        const res = await apiCall('/api/fleet/scan', 'POST', {
            subnet,
            port: 12000,
            auto_enroll: autoEnroll
        });
        if (!res.ok) {
            if (banner) banner.textContent = `[SCAN REJECTED] ${res.error || 'Invalid subnet'}`;
            toast('LAN scan rejected: ' + (res.error || 'Invalid subnet'), 'err');
            return;
        }
        const found = (res.discovered || []).length;
        if (banner) {
            banner.textContent = `[SCAN COMPLETE] Found ${found} active Mech Studio node(s) across ${res.hosts_probed || 0} host(s) in ${res.elapsed_ms || 0} ms.`;
        }
        toast(`LAN scan complete: ${found} active node(s) found.`);
    } catch (e) {
        if (banner) banner.textContent = `[SCAN ERROR] ${e.message}`;
        toast('LAN scan failed: ' + e.message, 'err');
    }
}

async function addNodeManual() {
    const ip = document.getElementById('add-node-ip').value.trim();
    const wgIp = document.getElementById('add-node-wg-ip').value.trim();
    const role = document.getElementById('add-node-role').value;
    const notes = document.getElementById('add-node-notes').value.trim();
    if (!ip) {
        toast('Enter a physical IPv4 address first.', 'err');
        return;
    }
    toast(`Enrolling node ${ip} (${role})...`);
    try {
        const res = await apiCall('/api/fleet/node/add', 'POST', {
            ip_address: ip,
            wg_ip: wgIp,
            fleet_role: role,
            notes,
            enroll: true
        });
        if (res && res.ok === false) {
            toast('Enroll rejected: ' + (res.error || 'Validation failed'), 'err');
            return;
        }
        document.getElementById('add-node-ip').value = '';
        document.getElementById('add-node-wg-ip').value = '';
        document.getElementById('add-node-notes').value = '';
        toast(`Node ${ip} enrolled and synced.`);
    } catch (e) {
        toast('Failed to enroll node: ' + e.message, 'err');
    }
}

async function enrollSingleNode(nodeUuid) {
    toast(`Enrolling ${nodeUuid} with Mech-Manager...`);
    try {
        const res = await apiCall('/api/fleet/enroll', 'POST', { target: nodeUuid });
        if (res.ok) {
            toast(`Enrolled ${res.hostname || nodeUuid} via ${res.method || 'API'}.`);
        } else {
            toast(`Enroll error: ${res.error || 'Failed'}`, 'err');
        }
    } catch (e) {
        toast('Enroll failed: ' + e.message, 'err');
    }
}

async function enrollAllNodes() {
    toast('Enrolling all discovered nodes and broadcasting WireGuard (mech0) mesh...');
    try {
        await apiCall('/api/fleet/enroll', 'POST', { target: 'ALL' });
        toast('All nodes enrolled and peer mesh synchronized.');
    } catch (e) {
        toast('Enroll all failed: ' + e.message, 'err');
    }
}

// ============================================================================
// POP-OUT MODAL 2: NODE INSPECTOR & I/O COMMISSIONING
// ============================================================================
function openInspectorModal(nodeUuid) {
    g_activeInspectorUuid = nodeUuid;
    const modal = document.getElementById('inspector-modal');
    if (modal) {
        modal.classList.add('open');
        const bodyEl = document.getElementById('insp-modal-body');
        if (bodyEl) bodyEl.scrollTop = 0;
        renderInspectorModalContent(nodeUuid, true);
        loadNodeBlackbox(nodeUuid, false);
    }
}

async function loadNodeBlackbox(nodeUuid, showToast = false) {
    if (!nodeUuid) return;
    try {
        const res = await fetch(`/api/fleet/blackbox?target=${encodeURIComponent(nodeUuid)}&limit=50`, { credentials: 'same-origin' });
        const data = await res.json();
        if (data && data.ok) {
            g_inspectorBlackboxCache[nodeUuid] = data;
            if (showToast) toast(`Refreshed /dev/shm/mech_blackbox (${(data.events || []).length} events).`);
        } else {
            g_inspectorBlackboxCache[nodeUuid] = { ok: false, error: data.error || `HTTP ${res.status}` };
            if (showToast) toast('Blackbox query: ' + (data.error || `HTTP ${res.status}`), 'err');
        }
        if (g_activeInspectorUuid === nodeUuid) {
            renderInspectorModalContent(nodeUuid, true);
        }
    } catch (e) {
        if (showToast) toast('Blackbox fetch failed: ' + e.message, 'err');
    }
}

function formatBlackboxTs(ms) {
    const n = Number(ms || 0);
    if (!n || n <= 0) return '--';
    try {
        return new Date(n).toISOString().replace('T', ' ').replace('Z', ' UTC');
    } catch (_) {
        return String(ms);
    }
}

function blackboxSevBadge(sev) {
    const s = String(sev || 'INFO').toUpperCase();
    if (s === 'CRITICAL' || s === 'FAULT') return `<span class="badge badge-red">${esc(s)}</span>`;
    if (s === 'WARN') return `<span class="badge badge-amber">${esc(s)}</span>`;
    return `<span class="badge badge-cyan">${esc(s)}</span>`;
}

function closeInspectorModal() {
    g_activeInspectorUuid = null;
    const modal = document.getElementById('inspector-modal');
    if (modal) modal.classList.remove('open');
}

function renderInspectorModalContent(nodeUuid, forceRender = false) {
    if (!g_state) return;
    const node = (g_state.nodes || []).find(n => n.node_uuid === nodeUuid || n.ip_address === nodeUuid);
    if (!node) return;

    const bodyEl = document.getElementById('insp-modal-body');
    if (!bodyEl) return;

    // Guard active/focused input & select elements during background 4s polls
    if (!forceRender && hasActiveInputInside(bodyEl)) {
        return;
    }

    const prevScrollTop = bodyEl.scrollTop;

    const titleEl = document.getElementById('insp-modal-title');
    if (titleEl) {
        titleEl.innerHTML = `&#x1F50D; NODE INSPECTOR // ${esc((node.hostname || '').toUpperCase())} (${esc(node.ip_address)} &bull; mech0 ${esc(node.wg_ip || '10.77.0.x')})`;
    }

    const footerLeft = document.getElementById('insp-modal-footer-left');
    if (footerLeft) {
        const studioUrl = safeNodeHttpUrl(node.ip_address, node.port, 12000);
        const hmiUrl = safeNodeHttpUrl(node.ip_address, node.hmi_port, 12001);
        footerLeft.innerHTML = `
            <a class="btn btn-sm btn-cyan" href="${esc(studioUrl)}" target="_blank" rel="noopener noreferrer">:12000 Mech Studio &#x2197;</a>
            <a class="btn btn-sm" href="${esc(hmiUrl)}" target="_blank" rel="noopener noreferrer">:12001 HMI Deck &#x2197;</a>
            <button class="btn btn-sm btn-emerald" data-action="pull-node-snapshot" data-uuid="${esc(node.node_uuid)}" data-hostname="${esc(node.hostname)}">&#x1F4BE; Pull Snapshot</button>
            <button class="btn btn-sm btn-amber" data-action="trigger-ota" data-uuid="${esc(node.node_uuid)}">&#x1F680; Trigger OTA Rebuild</button>
            <button class="btn btn-sm btn-red" data-action="delete-node" data-uuid="${esc(node.node_uuid)}" data-hostname="${esc(node.hostname)}">&#x2715; Delete Node</button>
        `;
    }

    const nics = node.nics || [];
    const globals = node.exposed_globals || [];
    const rpcBlocks = node.rpc_blocks || [];

    const nicsRows = nics.length === 0
        ? `<tr><td colspan="4" class="mono-dim">No physical NIC interfaces reported yet.</td></tr>`
        : nics.map(nic => {
            const role = (nic.port_role || 'MESH_CARRIER').toUpperCase();
            return `
            <tr>
                <td style="font-weight:700;color:var(--cyan);">${esc(nic.name)}</td>
                <td>${esc(nic.ipv4_cidr || nic.ipv4 || '--')}</td>
                <td class="mono-dim">${esc(nic.mac || '--')}</td>
                <td>
                    <select class="select" style="padding:3px 8px;font-size:11px;" data-change-action="nic-role" data-uuid="${esc(node.node_uuid)}" data-nic="${esc(nic.name)}">
                        <option value="MESH_CARRIER" ${role === 'MESH_CARRIER' ? 'selected' : ''}>MESH_CARRIER (WireGuard mech0 Endpoint)</option>
                        <option value="FIELD_IO_RAW" ${role === 'FIELD_IO_RAW' ? 'selected' : ''}>FIELD_IO_RAW (Unencrypted Local Controller Tether)</option>
                        <option value="UPSTREAM_WAN" ${role === 'UPSTREAM_WAN' ? 'selected' : ''}>UPSTREAM_WAN (Plant / Enterprise Uplink)</option>
                    </select>
                </td>
            </tr>`;
        }).join('');

    const globalsRows = globals.length === 0
        ? `<tr><td colspan="6" class="mono-dim">No external RO/RW globals published on this node.</td></tr>`
        : globals.map((g, idx) => {
            const isRw = g.access_scope === 'read_write';
            const inputId = `insp-gvl-val-${idx}`;
            return `
            <tr>
                <td style="font-weight:700;color:var(--cyan);">${esc(g.key)}</td>
                <td><span class="badge badge-muted">${esc(g.var_type)}</span></td>
                <td>${isRw ? `<span class="badge badge-amber">READ_WRITE (RW)</span>` : `<span class="badge badge-emerald">READ_ONLY (RO)</span>`}</td>
                <td style="font-weight:700;">${esc(g.value)}</td>
                <td class="mono-dim">${esc(g.description || '--')}</td>
                <td>
                    ${isRw ? `
                    <div class="toolbar-row" style="gap:4px;">
                        <input id="${inputId}" class="input" style="width:95px;padding:3px 6px;" value="${esc(g.value)}">
                        <button class="btn btn-sm btn-amber" data-action="write-gvl" data-uuid="${esc(node.node_uuid)}" data-key="${esc(g.key)}" data-input-id="${inputId}">Write</button>
                    </div>` : `<span class="mono-dim">Broadcast RO</span>`}
                </td>
            </tr>`;
        }).join('');

    const rpcRows = rpcBlocks.length === 0
        ? `<tr><td colspan="5" class="mono-dim">No Function Blocks have allow_remote_rpc = true on this node.</td></tr>`
        : rpcBlocks.map((b, idx) => {
            const argId = `insp-rpc-arg-${idx}`;
            return `
            <tr>
                <td style="font-weight:700;color:var(--emerald);">${esc(b.name)}()</td>
                <td><span class="badge badge-cyan">${esc(b.family || 'GENERAL')}</span></td>
                <td><span class="badge ${b.last_status === 'OK' ? 'badge-emerald' : 'badge-amber'}">${esc(b.last_status || 'OK')}</span> (${Number(b.last_duration_ms || 0).toFixed(2)} ms)</td>
                <td>${Number(b.run_count || 0)} runs</td>
                <td>
                    <div class="toolbar-row" style="gap:4px;">
                        <input id="${argId}" class="input" style="width:110px;padding:3px 6px;" placeholder="JSON args (opt)">
                        <button class="btn btn-sm btn-emerald" data-action="call-rpc" data-uuid="${esc(node.node_uuid)}" data-block="${esc(b.name)}" data-input-id="${argId}">&#x25B6; Execute RPC</button>
                    </div>
                </td>
            </tr>`;
        }).join('');

    bodyEl.innerHTML = `
        <!-- Top Row: PLC Keyswitch + Appliance Identity -->
        <div class="two-col-grid">
            <div class="panel" style="margin-bottom:0;">
                <div class="panel-header">
                    <div class="panel-title">&#x1F511; REMOTE PLC KEYSWITCH &amp; RUNTIME STATE</div>
                    ${node.plc_running
                        ? `<span class="badge badge-emerald">CYCLIC SCAN RUNNING (${Number(node.scan_time_us || 0)} µs)</span>`
                        : `<span class="badge badge-amber">CYCLIC SCAN PAUSED</span>`}
                </div>
                <div class="panel-body">
                    <div class="toolbar-row" style="justify-content:space-between;">
                        <div class="mono-dim">
                            Ticks: <strong style="color:var(--text-primary);">${Number(node.loop_ticks || 0).toLocaleString()}</strong> &bull;
                            Uptime: <strong style="color:var(--text-primary);">${formatUptime(node.uptime_sec)}</strong> &bull;
                            Git: <strong style="color:var(--emerald);">${esc(node.git_commit || '--')}</strong>
                        </div>
                        <div class="toolbar-row" style="gap:6px;">
                            <button class="btn btn-emerald" data-action="plc-control" data-uuid="${esc(node.node_uuid)}" data-plc-action="run">&#x25B6; RUN</button>
                            <button class="btn btn-amber" data-action="plc-control" data-uuid="${esc(node.node_uuid)}" data-plc-action="pause">&#x23F8; PAUSE</button>
                            <button class="btn btn-cyan" data-action="plc-control" data-uuid="${esc(node.node_uuid)}" data-plc-action="restart">&#x21BB; RESTART</button>
                        </div>
                    </div>
                </div>
            </div>

            <div class="panel" style="margin-bottom:0;">
                <div class="panel-header">
                    <div class="panel-title">&#x1F6E1; APPLIANCE ROLE &amp; WIREGUARD (mech0) ASSIGNMENT</div>
                </div>
                <div class="panel-body">
                    <div class="toolbar-row" style="justify-content:space-between;">
                        <div>
                            <div class="mono-dim">UUID: ${esc(node.node_uuid)}</div>
                            <div class="mono-dim">PubKey: ${esc(node.wg_public_key || '--')}</div>
                        </div>
                        <div class="toolbar-row" style="gap:6px;">
                            <input class="input" style="width:115px;padding:4px 8px;" value="${esc(node.wg_ip || '10.77.0.x')}"
                                data-change-action="wg-ip" data-uuid="${esc(node.node_uuid)}" title="WireGuard mech0 IP">
                            <select class="select" style="padding:4px 8px;" data-change-action="node-role" data-uuid="${esc(node.node_uuid)}">
                                <option value="server_node" ${node.fleet_role === 'server_node' ? 'selected' : ''}>server_node</option>
                                <option value="plc_controller" ${node.fleet_role === 'plc_controller' ? 'selected' : ''}>plc_controller</option>
                                <option value="hmi_deck" ${node.fleet_role === 'hmi_deck' ? 'selected' : ''}>hmi_deck</option>
                                <option value="edge_node" ${node.fleet_role === 'edge_node' ? 'selected' : ''}>edge_node</option>
                            </select>
                        </div>
                    </div>
                </div>
            </div>
        </div>

        <!-- Hardware & NIC Port Roles -->
        <div class="panel" style="margin-bottom:0;">
            <div class="panel-header">
                <div class="panel-title">&#x1F5A7; HARDWARE NETWORK INTERFACES &amp; PORT ROLES (NIC ROLE ASSIGNMENT)</div>
                <span class="mono-dim">HAL Profile: ${esc(node.hal_profile || 'GENERIC_LINUX_X86')}</span>
            </div>
            <div class="table-wrap">
                <table class="ind-table">
                    <thead>
                        <tr>
                            <th>Interface</th>
                            <th>IPv4 Address</th>
                            <th>MAC Address</th>
                            <th>Assigned Port Role</th>
                        </tr>
                    </thead>
                    <tbody>${nicsRows}</tbody>
                </table>
            </div>
        </div>

        <!-- Published RO/RW Globals -->
        <div class="panel" style="margin-bottom:0;">
            <div class="panel-header">
                <div class="panel-title">&#x1F4E1; PUBLISHED EXTERNAL GLOBALS (RO / RW COMMISSIONING)</div>
                <span class="badge badge-cyan">${globals.length} PUBLISHED TAGS</span>
            </div>
            <div class="table-wrap">
                <table class="ind-table">
                    <thead>
                        <tr>
                            <th>Global Tag Key</th>
                            <th>Type</th>
                            <th>Access Scope</th>
                            <th>Live Value</th>
                            <th>Description</th>
                            <th>Commissioning Write</th>
                        </tr>
                    </thead>
                    <tbody>${globalsRows}</tbody>
                </table>
            </div>
        </div>

        <!-- Remote RPC Function Blocks -->
        <div class="panel" style="margin-bottom:0;">
            <div class="panel-header">
                <div class="panel-title">&#x26A1; REMOTE-CALLABLE FUNCTION BLOCKS (allow_remote_rpc = true)</div>
                <span class="badge badge-emerald">${rpcBlocks.length} RPC BLOCKS</span>
            </div>
            <div class="table-wrap">
                <table class="ind-table">
                    <thead>
                        <tr>
                            <th>Function Block</th>
                            <th>Family</th>
                            <th>Last Status / Duration</th>
                            <th>Executions</th>
                            <th>1-Click Test Execution</th>
                        </tr>
                    </thead>
                    <tbody>${rpcRows}</tbody>
                </table>
            </div>
        </div>

        ${renderInspectorBlackboxPanel(node)}
    `;
    bodyEl.scrollTop = prevScrollTop;
}

function renderInspectorBlackboxPanel(node) {
    const liveBb = g_inspectorBlackboxCache[node.node_uuid];
    const sumBb = node.blackbox_recent_faults || {};
    const mounted = (liveBb && liveBb.ok) ? !!liveBb.mounted : !!sumBb.mounted;
    const restartCnt = (liveBb && liveBb.ok) ? Number(liveBb.restart_count || 0) : Number(sumBb.restart_count || 0);
    const totalEvts = (liveBb && liveBb.ok) ? Number(liveBb.total_events || 0) : Number(sumBb.total_events || 0);
    const faultCnt = (liveBb && liveBb.ok) ? Number(liveBb.fault_count || 0) : Number(sumBb.fault_count || 0);
    const evts = (liveBb && liveBb.ok && Array.isArray(liveBb.events))
        ? liveBb.events
        : (Array.isArray(sumBb.items) ? sumBb.items : []);

    const rowsHtml = evts.length === 0
        ? `<tr><td colspan="6" class="mono-dim">${liveBb && liveBb.error ? esc(liveBb.error) : 'No post-mortem flight events recorded yet.'}</td></tr>`
        : evts.slice(0, 40).map(ev => {
            const durTxt = Number(ev.duration_us || 0) > 0 ? `${Number(ev.duration_us).toLocaleString()} µs` : '--';
            const sigTxt = Number(ev.sig_or_code || 0) !== 0 ? ` [code=${Number(ev.sig_or_code)}]` : '';
            return `
            <tr>
                <td class="mono-dim">#${Number(ev.seq_id || 0)}</td>
                <td class="mono-dim">${esc(formatBlackboxTs(ev.wall_epoch_ms))}</td>
                <td>${blackboxSevBadge(ev.severity)}</td>
                <td style="font-weight:700;color:var(--cyan);">${esc(ev.event_type)}</td>
                <td style="font-weight:700;">${esc(ev.subject || '--')}</td>
                <td>
                    <div>${esc(ev.detail || '--')}</div>
                    <div class="mono-dim">${esc(durTxt + sigTxt)}</div>
                </td>
            </tr>`;
        }).join('');

    return `
        <!-- Shared-Memory Flight Recorder (/dev/shm/mech_blackbox) -->
        <div class="panel" style="margin-bottom:0;">
            <div class="panel-header">
                <div class="panel-title">&#x1F6E9; POST-MORTEM FLIGHT RECORDER (/dev/shm/mech_blackbox &bull; 256 KB RING)</div>
                <div class="toolbar-row" style="gap:6px;">
                    ${mounted ? `<span class="badge badge-emerald">SHM MOUNTED</span>` : `<span class="badge badge-muted">UNMOUNTED</span>`}
                    <span class="badge badge-cyan">EVENTS: ${totalEvts.toLocaleString()}</span>
                    <span class="badge ${faultCnt > 0 ? 'badge-amber' : 'badge-emerald'}">FAULTS/WARNS: ${faultCnt.toLocaleString()}</span>
                    <span class="badge badge-muted">RESTARTS: ${restartCnt}</span>
                    <button class="btn btn-sm btn-cyan" data-action="refresh-blackbox" data-uuid="${esc(node.node_uuid)}">&#x21BB; Refresh Blackbox</button>
                </div>
            </div>
            <div class="table-wrap" style="max-height:260px;overflow-y:auto;">
                <table class="ind-table">
                    <thead>
                        <tr>
                            <th>Seq</th>
                            <th>Wall Time (UTC)</th>
                            <th>Severity</th>
                            <th>Event Type</th>
                            <th>Subject</th>
                            <th>Detail / Duration</th>
                        </tr>
                    </thead>
                    <tbody>${rowsHtml}</tbody>
                </table>
            </div>
        </div>
    `;
}

async function updateNodeNicRole(nodeUuid, nicName, portRole) {
    toast(`Pushing NIC role ${nicName} -> ${portRole} to target PLC...`);
    try {
        const res = await apiCall('/api/fleet/nic_roles', 'POST', {
            target: nodeUuid,
            nic_name: nicName,
            port_role: portRole
        });
        if (res && res.ok === false) {
            toast(`NIC role rejected: ${res.error || 'Target PLC rejected change'}`, 'err');
            await fetchState();
            if (g_activeInspectorUuid) renderInspectorModalContent(g_activeInspectorUuid, true);
            return;
        }
        toast(`Pushed & committed ${nicName} -> ${portRole}.`);
    } catch (e) {
        toast('NIC role update failed: ' + e.message, 'err');
        await fetchState();
    }
}

async function updateNodeRole(nodeUuid, role) {
    try {
        const res = await apiCall('/api/fleet/node/update', 'POST', {
            target: nodeUuid,
            fleet_role: role
        });
        if (res && res.ok === false) {
            toast('Role update rejected: ' + (res.error || 'Failed'), 'err');
            await fetchState();
            return;
        }
        toast(`Updated ${nodeUuid} role to ${role}`);
    } catch (e) {
        toast('Role update failed: ' + e.message, 'err');
    }
}

async function updateNodeWgConfig(nodeUuid, patchObj) {
    try {
        const body = Object.assign({ target: nodeUuid }, patchObj);
        const res = await apiCall('/api/fleet/node/update', 'POST', body);
        if (res && res.ok === false) {
            toast(`WireGuard update rejected: ${res.error || 'Failed'}`, 'err');
            await fetchState();
            return;
        }
        toast(`Updated WireGuard (mech0) configuration for ${nodeUuid}.`);
    } catch (e) {
        toast('WireGuard update failed: ' + e.message, 'err');
    }
}

// ============================================================================
// TAB 2: WIREGUARD (mech0) TRUST BROKER & TOPOGRAPHICAL MAP
// ============================================================================
function renderTrustTab(forceRender = false) {
    if (!g_state) return;
    const nodes = g_state.nodes || [];
    const tokenBadge = document.getElementById('trust-token-badge');
    if (tokenBadge) {
        tokenBadge.textContent = `MASTER TOKEN: ${g_state.manager_token_preview || '••••••••'}`;
    }

    // 1. WireGuard (mech0) Trust Broker Table — guard active inputs/selects during 4s polls ([HIGH-06])
    const meshTbody = document.getElementById('trust-mesh-tbody');
    if (meshTbody && (forceRender || !hasActiveInputInside(meshTbody))) {
        meshTbody.innerHTML = nodes.map(n => {
            const peers = n.paired_peers || n.devices || [];
            const peerTags = peers.length === 0
                ? `<span class="mono-dim">No peers paired yet</span>`
                : peers.map(p => `<span class="badge ${p.online ? 'badge-emerald' : 'badge-muted'}" style="margin-right:4px;">${esc(p.name)} (${esc(p.ip)})</span>`).join('');
            const encMode = (n.encryption_mode || 'ENABLED').toUpperCase();
            const appStatus = (n.approval_status || 'APPROVED').toUpperCase();

            return `
            <tr>
                <td>
                    <div style="font-weight:700;color:var(--text-primary);">${esc(n.hostname)}</div>
                    <div class="mono-dim">${roleLabelText(n.fleet_role)}</div>
                </td>
                <td>
                    <input class="input" style="width:115px;padding:3px 7px;color:var(--cyan);font-weight:700;"
                        value="${esc(n.wg_ip || '10.77.0.x')}"
                        data-change-action="wg-ip" data-uuid="${esc(n.node_uuid)}">
                </td>
                <td class="mono-dim">${esc(getMeshCarrierNic(n))}</td>
                <td><span class="mono-dim" title="${esc(n.wg_public_key)}">${esc((n.wg_public_key || '').slice(0, 20))}${n.wg_public_key ? '...' : '--'}</span></td>
                <td>
                    <select class="select" style="padding:3px 7px;font-size:11px;"
                        data-change-action="encryption-mode" data-uuid="${esc(n.node_uuid)}">
                        <option value="ENABLED" ${encMode === 'ENABLED' ? 'selected' : ''}>ENABLED (WireGuard mech0)</option>
                        <option value="BENCH_BYPASS" ${encMode === 'BENCH_BYPASS' ? 'selected' : ''}>BENCH_BYPASS (Plaintext LAN)</option>
                    </select>
                </td>
                <td>
                    <select class="select" style="padding:3px 7px;font-size:11px;"
                        data-change-action="approval-status" data-uuid="${esc(n.node_uuid)}">
                        <option value="APPROVED" ${appStatus === 'APPROVED' ? 'selected' : ''}>APPROVED (In Mesh)</option>
                        <option value="REVOKED" ${appStatus === 'REVOKED' ? 'selected' : ''}>REVOKED (Quarantined)</option>
                    </select>
                </td>
                <td>${peerTags}</td>
                <td>
                    <div class="toolbar-row" style="gap:4px;">
                        <button class="btn btn-sm btn-emerald" data-action="enroll-node" data-uuid="${esc(n.node_uuid)}">Re-Key</button>
                        <button class="btn btn-sm btn-cyan" data-action="open-inspector" data-uuid="${esc(n.node_uuid)}">NICs / I/O</button>
                        <button class="btn btn-sm btn-red" data-action="delete-node" data-uuid="${esc(n.node_uuid)}" data-hostname="${esc(n.hostname)}" title="Delete node">&#x2715;</button>
                    </div>
                </td>
            </tr>`;
        }).join('');
    }

    // 2. Topographical Producer-to-Consumer Chains
    const topoContainer = document.getElementById('topology-chains-container');
    if (topoContainer) {
        const links = g_state.topology_links || [];
        if (links.length === 0) {
            topoContainer.innerHTML = `<div class="mono-dim">No cross-node producer-to-consumer links detected yet.</div>`;
        } else {
            topoContainer.innerHTML = links.map(lk => {
                const isBypass = (lk.encryption_mode || '').toUpperCase() === 'BENCH_BYPASS';
                return `
                <div class="topo-chain-card">
                    <div class="topo-endpoint">
                        <span class="badge badge-cyan">PRODUCER</span>
                        <span class="topo-node-name">${esc(lk.producer_node)}</span>
                        <span class="wg-pill">${esc(lk.producer_wg_ip)}</span>
                        <span class="topo-tag-pill">${esc(lk.producer_tag)}</span>
                    </div>
                    <div class="topo-arrow">
                        <span>&#x2794;</span>
                        <span class="badge ${isBypass ? 'badge-amber' : 'badge-emerald'}">${esc(lk.operation)} over ${esc(lk.transport)}</span>
                        <span>&#x2794;</span>
                    </div>
                    <div class="topo-endpoint">
                        <span class="badge badge-emerald">CONSUMER</span>
                        <span class="topo-node-name">${esc(lk.consumer_node)}</span>
                        <span class="wg-pill">${esc(lk.consumer_wg_ip)}</span>
                        <span class="topo-tag-pill">${esc(lk.consumer_target)}</span>
                    </div>
                </div>`;
            }).join('');
        }
    }

    // Non-destructively sync Node filter dropdown in Master Shared Directory
    const filterNodeSel = document.getElementById('gvl-filter-node');
    if (filterNodeSel && (forceRender || document.activeElement !== filterNodeSel)) {
        const nodeOpts = [{ value: 'ALL', label: 'All Fleet Nodes' }];
        nodes.forEach(n => {
            nodeOpts.push({
                value: n.hostname || '',
                label: `${n.hostname} (mech0 ${n.wg_ip || n.ip_address})`
            });
        });
        syncSelectOptions(filterNodeSel, nodeOpts);
    }

    const filterNode = filterNodeSel ? (filterNodeSel.value || 'ALL') : 'ALL';
    const filterScope = (document.getElementById('gvl-filter-scope') || {}).value || 'ALL';
    const filterSearch = ((document.getElementById('gvl-filter-search') || {}).value || '').trim().toLowerCase();

    // 3. Combined Master Shared Directory — guard focused commissioning inputs during 4s polls ([HIGH-06])
    const dirTbody = document.getElementById('master-directory-tbody');
    if (dirTbody && (forceRender || !hasActiveInputInside(dirTbody))) {
        const savedRpcDrafts = {};
        dirTbody.querySelectorAll('input[data-rpc-draft]').forEach(inp => {
            if (inp.value) savedRpcDrafts[inp.dataset.rpcDraft] = inp.value;
        });

        const items = [];
        (g_state.published_globals || []).forEach(g => {
            items.push({
                kind: 'GLOBAL',
                scope: g.access_scope || 'read_only',
                node_uuid: g.node_uuid,
                hostname: g.hostname,
                ip_address: g.ip_address,
                wg_ip: g.wg_ip,
                symbol: g.key,
                type_label: `${g.var_type} (${g.family || 'GENERAL'})`,
                live_val: g.value,
                desc: g.description || `Updated: ${g.updated_at || '--'}`,
                raw: g
            });
        });
        (g_state.published_rpc_blocks || []).forEach(b => {
            items.push({
                kind: 'RPC_BLOCK',
                scope: 'rpc_block',
                node_uuid: b.node_uuid,
                hostname: b.hostname,
                ip_address: b.ip_address,
                wg_ip: b.wg_ip,
                symbol: b.name,
                type_label: `${b.block_type || 'DLANG'} (${b.family || 'RPC'})`,
                live_val: `${b.last_status || 'OK'} (${Number(b.last_duration_ms || 0).toFixed(2)} ms)`,
                desc: `${Number(b.run_count || 0)} runs • Last: ${b.last_run || '--'}`,
                raw: b
            });
        });

        const filtered = items.filter(it => {
            if (filterNode !== 'ALL' && it.hostname !== filterNode) return false;
            if (filterScope !== 'ALL' && it.scope !== filterScope) return false;
            if (filterSearch) {
                const hay = `${it.hostname} ${it.symbol} ${it.type_label} ${it.desc}`.toLowerCase();
                if (!hay.includes(filterSearch)) return false;
            }
            return true;
        });

        if (filtered.length === 0) {
            dirTbody.innerHTML = `<tr><td colspan="7" class="mono-dim" style="text-align:center;padding:18px;">No matching published globals or RPC blocks.</td></tr>`;
        } else {
            dirTbody.innerHTML = filtered.map((it, idx) => {
                let scopeBadge = `<span class="badge badge-emerald">EXTERNAL RO</span>`;
                if (it.scope === 'read_write') scopeBadge = `<span class="badge badge-amber">EXTERNAL RW</span>`;
                if (it.scope === 'rpc_block') scopeBadge = `<span class="badge badge-cyan">REMOTE RPC</span>`;

                const ctrlId = `dir-ctrl-${idx}`;
                const draftKey = `${it.node_uuid}:${it.symbol}`;
                let actionHtml = `<span class="mono-dim">Broadcast RO Stream</span>`;
                if (it.scope === 'read_write') {
                    actionHtml = `
                    <div class="toolbar-row" style="gap:4px;">
                        <input id="${ctrlId}" class="input" style="width:95px;padding:3px 6px;" value="${esc(it.live_val)}">
                        <button class="btn btn-sm btn-amber" data-action="write-gvl" data-uuid="${esc(it.node_uuid)}" data-key="${esc(it.symbol)}" data-input-id="${ctrlId}">Write RW</button>
                    </div>`;
                } else if (it.scope === 'rpc_block') {
                    const prevRpcVal = savedRpcDrafts[draftKey] || '';
                    actionHtml = `
                    <div class="toolbar-row" style="gap:4px;">
                        <input id="${ctrlId}" class="input" style="width:95px;padding:3px 6px;" placeholder="JSON args" data-rpc-draft="${esc(draftKey)}" value="${esc(prevRpcVal)}">
                        <button class="btn btn-sm btn-emerald" data-action="call-rpc" data-uuid="${esc(it.node_uuid)}" data-block="${esc(it.symbol)}" data-input-id="${ctrlId}">&#x25B6; Call RPC</button>
                    </div>`;
                }

                return `
                <tr>
                    <td>
                        <span style="font-weight:700;">${esc(it.hostname)}</span>
                        <span class="wg-pill" style="margin-left:5px;">${esc(it.wg_ip || it.ip_address)}</span>
                    </td>
                    <td style="font-weight:700;color:var(--cyan);">${esc(it.symbol)}${it.kind === 'RPC_BLOCK' ? '()' : ''}</td>
                    <td><span class="badge badge-muted">${esc(it.type_label)}</span></td>
                    <td>${scopeBadge}</td>
                    <td style="font-weight:700;">${esc(it.live_val)}</td>
                    <td class="mono-dim">${esc(it.desc)}</td>
                    <td>${actionHtml}</td>
                </tr>`;
            }).join('');
        }
    }
}

async function triggerSyncPeers() {
    toast('Broadcasting approved WireGuard (mech0) & X-Mech-Token peer roster to all nodes...');
    try {
        const res = await apiCall('/api/fleet/sync_peers', 'POST', {});
        const cnt = res.nodes_updated !== undefined ? res.nodes_updated : (res.nodes || res.synced_nodes || []).length;
        toast(`Peer mesh synchronized across ${cnt} fleet node(s).`);
    } catch (e) {
        toast('Peer sync failed: ' + e.message, 'err');
    }
}

async function rotateMasterToken() {
    if (!confirm('Rotate the Fleet Master Token and re-issue per-node HMAC tokens across all approved nodes?')) return;
    toast('Rotating Master Token & re-syncing approved fleet nodes...');
    try {
        await apiCall('/api/fleet/rotate_token', 'POST', {});
        toast('Master token rotated and isolated per-node HMAC tokens distributed.');
    } catch (e) {
        toast('Token rotation failed: ' + e.message, 'err');
    }
}

async function writeGlobalValue(nodeUuid, key, inputId) {
    const inp = document.getElementById(inputId);
    if (!inp) return;
    const val = inp.value;
    toast(`Writing ${key} = ${val} on ${nodeUuid}...`);
    try {
        const res = await apiCall('/api/fleet/rpc/gvl', 'POST', {
            target: nodeUuid,
            key: key,
            value: val
        });
        if (res.ok) {
            toast(`Updated ${key} = ${val} (${res.http_status || 200})`);
        } else {
            toast(`Write rejected (${res.http_status || 'ERR'}): ${extractApiError(res)}`, 'err');
        }
    } catch (e) {
        toast('GVL write error: ' + e.message, 'err');
    }
}

async function callRemoteRpc(nodeUuid, blockName, inputId) {
    const inp = document.getElementById(inputId);
    const args = inp ? inp.value.trim() : '';
    toast(`Executing remote RPC ${blockName}() on ${nodeUuid}...`);
    try {
        const res = await apiCall('/api/fleet/rpc/call', 'POST', {
            target: nodeUuid,
            block: blockName,
            args: args
        });
        if (res.ok) {
            toast(`RPC ${blockName}() succeeded on ${res.hostname || nodeUuid}`);
        } else {
            toast(`RPC ${blockName}() failed: ${extractApiError(res)}`, 'err');
        }
    } catch (e) {
        toast('RPC call error: ' + e.message, 'err');
    }
}

// ============================================================================
// TAB 3: CARTRIDGE SNAPSHOT VAULT & VISUAL DIFF VIEWER
// ============================================================================
function renderVaultTab(forceRender = false) {
    if (!g_state) return;
    const nodes = g_state.nodes || [];
    const snaps = g_state.snapshots || [];

    const pullSel = document.getElementById('snap-pull-target');
    if (pullSel && (forceRender || document.activeElement !== pullSel)) {
        const pullOpts = [{ value: 'ALL', label: 'ALL Online Fleet Nodes' }];
        nodes.forEach(n => {
            pullOpts.push({ value: n.node_uuid, label: `${n.hostname} (${n.ip_address})` });
        });
        syncSelectOptions(pullSel, pullOpts);
    }

    const tbody = document.getElementById('vault-snapshots-tbody');
    if (tbody) {
        if (snaps.length === 0) {
            tbody.innerHTML = `<tr><td colspan="9" class="mono-dim" style="text-align:center;padding:18px;">No cartridge snapshots in vault yet. Click "Pull Snapshot into Vault" above.</td></tr>`;
        } else {
            tbody.innerHTML = snaps.map(s => {
                const snapId = Number(s.id) || 0;
                const mapCnt = Number(s.mapper_flows_count || 0);
                return `
                <tr>
                    <td style="font-weight:700;color:var(--cyan);">#${snapId}</td>
                    <td><span class="badge badge-cyan">${esc(s.snapshot_tag)}</span></td>
                    <td style="font-weight:700;">${esc(s.hostname)} <span class="mono-dim">(${esc(s.ip_address)})</span></td>
                    <td class="mono-dim">${esc((s.cartridge_sha256 || '').slice(0, 16))}…</td>
                    <td><span class="badge badge-emerald">${esc(s.git_commit || '--')}</span></td>
                    <td>${Number(s.blocks_count || 0)} FB / ${Number(s.globals_count || 0)} GVL / ${Number(s.tasks_count || 0)} TSK / ${Number(s.hmi_screens_count || 0)} HMI / ${mapCnt} MAP</td>
                    <td class="mono-dim">${esc(s.created_at)}</td>
                    <td class="mono-dim">${esc(s.notes || '--')}</td>
                    <td>
                        <div class="toolbar-row" style="gap: 5px;">
                            <button class="btn btn-sm btn-cyan" data-action="diff-select" data-snap-id="${snapId}" data-side="left">Diff A</button>
                            <button class="btn btn-sm btn-cyan" data-action="diff-select" data-snap-id="${snapId}" data-side="right">Diff B</button>
                            <button class="btn btn-sm btn-amber" data-action="rollback-node" data-snap-id="${snapId}" data-uuid="${esc(s.node_uuid)}" data-hostname="${esc(s.hostname)}">Rollback Node</button>
                            <a class="btn btn-sm" href="/api/vault/export?id=${encodeURIComponent(snapId)}">JSON &#x2913;</a>
                            <button class="btn btn-sm btn-red" data-action="delete-snapshot" data-snap-id="${snapId}">&#x2715;</button>
                        </div>
                    </td>
                </tr>`;
            }).join('');
        }
    }

    const deploySel = document.getElementById('deploy-snap-id');
    if (deploySel && (forceRender || document.activeElement !== deploySel)) {
        const deployOpts = snaps.map(s => ({
            value: String(Number(s.id) || 0),
            label: `#${Number(s.id) || 0} — ${s.snapshot_tag} (from ${s.hostname} @ ${s.created_at})`
        }));
        syncSelectOptions(deploySel, deployOpts);
    }

    const checklist = document.getElementById('deploy-targets-checklist');
    if (checklist && (forceRender || !hasActiveInputInside(checklist))) {
        const nodeSig = nodes.map(n => `${n.node_uuid}:${n.hostname}:${n.wg_ip || n.ip_address}`).join('|');
        if (checklist.dataset.nodeSig !== nodeSig) {
            const checkedSet = new Set();
            checklist.querySelectorAll('input[type="checkbox"]:checked').forEach(cb => checkedSet.add(cb.value));
            checklist.innerHTML = nodes.map(n => `
                <label style="font-family:var(--font-mono);font-size:12px;display:flex;align-items:center;gap:6px;cursor:pointer;">
                    <input type="checkbox" class="deploy-target-cb" value="${esc(n.node_uuid)}" ${checkedSet.has(n.node_uuid) ? 'checked' : ''}>
                    <span>${esc(n.hostname)} <span class="mono-dim">(${esc(n.wg_ip || n.ip_address)})</span></span>
                </label>
            `).join('');
            checklist.dataset.nodeSig = nodeSig;
        }
    }

    const leftSel = document.getElementById('diff-left-select');
    const rightSel = document.getElementById('diff-right-select');
    if (leftSel && rightSel) {
        const specOpts = [];
        nodes.forEach(n => {
            specOpts.push({
                value: `live:${n.node_uuid}`,
                label: `[LIVE NODE] ${n.hostname} (${n.ip_address})`
            });
        });
        snaps.forEach(s => {
            const sid = Number(s.id) || 0;
            specOpts.push({
                value: `snap:${sid}`,
                label: `[SNAPSHOT #${sid}] ${s.snapshot_tag} (${s.hostname})`
            });
        });
        if (forceRender || document.activeElement !== leftSel) {
            syncSelectOptions(leftSel, specOpts, null, 0);
        }
        if (forceRender || document.activeElement !== rightSel) {
            syncSelectOptions(rightSel, specOpts, null, specOpts.length > 1 ? 1 : 0);
        }
    }
}

async function pullSnapshotNow() {
    const target = document.getElementById('snap-pull-target').value;
    const tag = document.getElementById('snap-pull-tag').value.trim();
    const notes = document.getElementById('snap-pull-notes').value.trim();
    toast(`Pulling cartridge snapshot from ${target}...`);
    try {
        const res = await apiCall('/api/snapshots/pull', 'POST', { target, tag, notes });
        if (res.ok) {
            toast('Cartridge snapshot saved to Mech-Manager Vault.');
            document.getElementById('snap-pull-tag').value = '';
            document.getElementById('snap-pull-notes').value = '';
        } else {
            toast(`Snapshot pull error: ${res.error || 'Failed'}`, 'err');
        }
    } catch (e) {
        toast('Snapshot pull failed: ' + e.message, 'err');
    }
}

async function pullSingleNodeSnapshot(nodeUuid, hostname) {
    toast(`Pulling live cartridge snapshot from ${hostname}...`);
    try {
        const res = await apiCall('/api/snapshots/pull', 'POST', {
            target: nodeUuid,
            tag: `manual-${(hostname || 'node').toLowerCase()}`,
            notes: `Captured from Fleet Command Matrix`
        });
        if (res.ok) {
            toast(`Saved snapshot #${res.snapshot_id} for ${hostname} (${res.blocks_count} FB, ${res.globals_count} GVL, ${res.hmi_screens_count || 0} HMI, ${res.mapper_flows_count || 0} MAP).`);
        } else {
            toast(`Snapshot error: ${res.error}`, 'err');
        }
    } catch (e) {
        toast('Snapshot failed: ' + e.message, 'err');
    }
}

async function deleteSnapshot(id) {
    if (!confirm(`Delete snapshot #${id} from vault?`)) return;
    try {
        await apiCall('/api/snapshots/delete', 'POST', { id: Number(id) });
        toast(`Deleted snapshot #${id}.`);
    } catch (e) {
        toast('Delete failed: ' + e.message, 'err');
    }
}

async function deploySelectedSnapshot() {
    const snapId = Number(document.getElementById('deploy-snap-id').value);
    if (!snapId) {
        toast('Select a snapshot to deploy first.', 'err');
        return;
    }
    const targets = [];
    document.querySelectorAll('.deploy-target-cb:checked').forEach(cb => targets.push(cb.value));
    if (targets.length === 0) {
        toast('Check at least one target node for deployment.', 'err');
        return;
    }
    const autoBackup = document.getElementById('deploy-auto-backup').checked;
    if (!confirm(`Deploy Snapshot #${snapId} to ${targets.length} target node(s)?`)) return;

    toast(`Deploying snapshot #${snapId} across ${targets.length} node(s)...`);
    try {
        const res = await apiCall('/api/snapshots/deploy', 'POST', {
            snapshot_id: snapId,
            targets,
            auto_backup: autoBackup
        });
        if (res.ok) {
            toast(`Snapshot #${snapId} atomically deployed and recompiled on target node(s).`);
        } else {
            const firstErr = Array.isArray(res.results) && res.results.find(r => !r.ok);
            toast(`Deployment failed: ${(firstErr && firstErr.error) || res.error || 'Check audit logs.'}`, 'err');
        }
    } catch (e) {
        toast('Deploy error: ' + e.message, 'err');
    }
}

async function quickRollbackNode(snapId, nodeUuid, hostname) {
    if (!confirm(`Atomically roll back ${hostname} to Snapshot #${snapId} (with automatic pre-rollback backup)?`)) return;
    toast(`Rolling back ${hostname} to Snapshot #${snapId}...`);
    try {
        const res = await apiCall('/api/snapshots/deploy', 'POST', {
            snapshot_id: Number(snapId),
            targets: [nodeUuid],
            auto_backup: true
        });
        if (res.ok) {
            toast(`${hostname} rolled back to Snapshot #${snapId}.`);
        } else {
            const firstErr = Array.isArray(res.results) && res.results.find(r => !r.ok);
            toast(`Rollback error on ${hostname}: ${(firstErr && firstErr.error) || res.error || 'Failed'}`, 'err');
        }
    } catch (e) {
        toast('Rollback failed: ' + e.message, 'err');
    }
}

function selectSnapForDiff(snapId, side) {
    const sel = document.getElementById(side === 'left' ? 'diff-left-select' : 'diff-right-select');
    if (sel) {
        sel.value = `snap:${snapId}`;
        runCartridgeDiff();
    }
}

async function runCartridgeDiff() {
    const left = document.getElementById('diff-left-select').value;
    const right = document.getElementById('diff-right-select').value;
    if (!left || !right) return;
    toast(`Computing structural diff between ${left} and ${right}...`);
    try {
        const res = await apiCall('/api/snapshots/diff', 'POST', { left, right });
        if (!res.ok) {
            toast('Diff failed: ' + (res.error || 'Unknown'), 'err');
            return;
        }
        renderDiffResult(res);
    } catch (e) {
        toast('Diff error: ' + e.message, 'err');
    }
}

function formatDiffItemSummary(item) {
    if (!item || typeof item !== 'object') return '';
    if (typeof item.code === 'string') return item.code;
    return JSON.stringify(item, null, 2);
}

function extractDiffLinesFromEntry(entry) {
    if (!entry || typeof entry !== 'object') return [];
    if (Array.isArray(entry.diff_lines) && entry.diff_lines.length > 0) {
        return entry.diff_lines;
    }
    if (typeof entry.unified_diff === 'string' && entry.unified_diff.length > 0) {
        return entry.unified_diff.split('\n');
    }
    return [];
}

function renderUnifiedDiffLines(linesArr) {
    if (!Array.isArray(linesArr) || linesArr.length === 0) return '';
    const rows = linesArr.map(line => {
        const s = String(line || '');
        let cls = 'diff-line diff-line-ctx';
        if (s.startsWith('+')) cls = 'diff-line diff-line-add';
        else if (s.startsWith('-')) cls = 'diff-line diff-line-del';
        return `<div class="${cls}">${esc(s)}</div>`;
    }).join('');
    return `<div class="diff-unified">${rows}</div>`;
}

function renderDiffResult(diff) {
    const panel = document.getElementById('diff-results-panel');
    const badges = document.getElementById('diff-summary-badges');
    const body = document.getElementById('diff-results-body');
    if (!panel || !body) return;

    panel.style.display = 'block';
    const sum = diff.summary || diff.counts || {};
    const leftMeta = diff.left || diff.left_meta || {};
    const rightMeta = diff.right || diff.right_meta || {};
    const leftLabel = leftMeta.label || leftMeta.hostname || 'Left (A)';
    const rightLabel = rightMeta.label || rightMeta.hostname || 'Right (B)';

    badges.innerHTML = `
        <span class="badge badge-cyan">${esc(leftLabel)} &#x2194; ${esc(rightLabel)}</span>
        <span class="badge ${sum.total_changes > 0 ? 'badge-amber' : 'badge-emerald'}">${Number(sum.total_changes || 0)} TOTAL DIFFERENCES</span>
        <span class="badge badge-muted">${Number(sum.blocks_changes || 0)} FB &bull; ${Number(sum.globals_changes || 0)} GVL &bull; ${Number(sum.tasks_changes || 0)} TSK &bull; ${Number(sum.hmi_changes || 0)} HMI &bull; ${Number(sum.mapper_changes || 0)} MAP</span>
    `;

    const sections = [
        { key: 'blocks_diff', fallbackKey: 'blocks', title: 'Function Blocks (Dlang / Logic Code & RPC Flags)' },
        { key: 'globals_diff', fallbackKey: 'globals', title: 'Global Variable List (GVL Values & Access Scopes)' },
        { key: 'tasks_diff', fallbackKey: 'tasks', title: 'Master Scheduler Tasks (Static Configuration)' },
        { key: 'hmi_diff', fallbackKey: 'hmi_screens', title: 'HMI Screens, Tabs & Widgets' },
        { key: 'mapper_diff', fallbackKey: 'mapper_flows', title: 'Process Mapper Flows (Stations & Orchestrator Steps)' }
    ];

    body.innerHTML = sections.map(sec => {
        const d = diff[sec.key] || diff[sec.fallbackKey] || {};
        const added = d.added || [];
        const removed = d.removed || [];
        const modified = d.modified || [];

        if (added.length === 0 && removed.length === 0 && modified.length === 0) {
            return `
            <div style="margin-bottom: 12px;">
                <div class="section-mini-title">${esc(sec.title)} — <span style="color:var(--emerald);">IDENTICAL (${Number(d.unchanged_count || 0)} unchanged)</span></div>
            </div>`;
        }

        let html = `<div style="margin-bottom: 16px;">
            <div class="section-mini-title">${esc(sec.title)} (+${added.length} added, -${removed.length} removed, ~${modified.length} modified, ${Number(d.unchanged_count || 0)} unchanged)</div>`;

        added.forEach(entry => {
            const id = entry.id || entry.name || entry.key || 'item';
            const diffLines = extractDiffLinesFromEntry(entry);
            const rightData = entry.item || entry.right || entry;
            const summaryTxt = formatDiffItemSummary(rightData);
            html += `
            <div class="diff-box">
                <div class="diff-box-header" style="color:var(--emerald);">+ ADDED in Right (B): ${esc(id)}</div>
                ${diffLines.length > 0
                    ? renderUnifiedDiffLines(diffLines)
                    : (summaryTxt ? `<div class="diff-unified"><div class="diff-line diff-line-add">${esc(summaryTxt)}</div></div>` : '')}
            </div>`;
        });
        removed.forEach(entry => {
            const id = entry.id || entry.name || entry.key || 'item';
            const diffLines = extractDiffLinesFromEntry(entry);
            const leftData = entry.item || entry.left || entry;
            const summaryTxt = formatDiffItemSummary(leftData);
            html += `
            <div class="diff-box">
                <div class="diff-box-header" style="color:var(--red);">&#x2212; REMOVED from Right (B): ${esc(id)}</div>
                ${diffLines.length > 0
                    ? renderUnifiedDiffLines(diffLines)
                    : (summaryTxt ? `<div class="diff-unified"><div class="diff-line diff-line-del">${esc(summaryTxt)}</div></div>` : '')}
            </div>`;
        });
        modified.forEach(item => {
            const id = item.id || item.name || item.key || 'item';
            const diffLines = extractDiffLinesFromEntry(item);
            const leftObj = item.left || {};
            const rightObj = item.right || {};
            const leftCode = formatDiffItemSummary(leftObj);
            const rightCode = formatDiffItemSummary(rightObj);

            html += `
            <div class="diff-box">
                <div class="diff-box-header" style="color:var(--amber);">~ MODIFIED: ${esc(id)}</div>
                ${diffLines.length > 0
                    ? renderUnifiedDiffLines(diffLines)
                    : `<div class="diff-cols">
                        <div class="diff-col">${esc(leftCode)}</div>
                        <div class="diff-col">${esc(rightCode)}</div>
                    </div>`}
            </div>`;
        });

        html += `</div>`;
        return html;
    }).join('');
}
window.renderDiffView = renderDiffResult;

// ============================================================================
// TAB 4: FLEET OTA PIPELINE & AUDIT TRAIL
// ============================================================================
function renderOtaTab() {
    if (!g_state) return;
    const nodes = g_state.nodes || [];
    const jobs = g_state.ota_jobs || [];
    const audits = g_state.audit_events || [];
    const refCommit = (g_state.kpi && g_state.kpi.reference_commit) || '--';

    const originBadge = document.getElementById('ota-origin-badge');
    if (originBadge) {
        originBadge.textContent = `FORGEJO origin/main: ${refCommit}`;
    }

    const alignTbody = document.getElementById('ota-alignment-tbody');
    if (alignTbody) {
        alignTbody.innerHTML = nodes.map(n => {
            const aligned = n.online && n.git_commit && n.git_commit === refCommit;
            return `
            <tr>
                <td style="font-weight:700;">${esc(n.hostname)}</td>
                <td>${esc(n.ip_address)} <span class="wg-pill">${esc(n.wg_ip || '10.77.0.x')}</span></td>
                <td>${roleBadgeHtml(n.fleet_role)} <span class="badge badge-muted">${esc(n.hal_profile)}</span></td>
                <td><span class="badge badge-cyan">${esc(n.git_commit || '--')}</span></td>
                <td><span class="badge badge-emerald">${esc(refCommit)}</span></td>
                <td>
                    ${!n.online
                        ? `<span class="badge badge-red">OFFLINE</span>`
                        : (aligned
                            ? `<span class="badge badge-emerald">ALIGNED WITH ORIGIN/MAIN</span>`
                            : `<span class="badge badge-amber">COMMIT DRIFT DETECTED</span>`)}
                </td>
                <td>
                    <button class="btn btn-sm btn-emerald" data-action="trigger-ota" data-uuid="${esc(n.node_uuid)}">
                        &#x1F528; Pull &amp; Rebuild Node (OTA)
                    </button>
                </td>
            </tr>`;
        }).join('');
    }

    const jobsTbody = document.getElementById('ota-jobs-tbody');
    if (jobsTbody) {
        if (jobs.length === 0) {
            jobsTbody.innerHTML = `<tr><td colspan="7" class="mono-dim" style="text-align:center;padding:16px;">No OTA build jobs executed yet.</td></tr>`;
        } else {
            jobsTbody.innerHTML = jobs.map(j => {
                const jobId = Number(j.id) || 0;
                const statusBadge = j.status === 'PASS'
                    ? `<span class="badge badge-emerald">PASS</span>`
                    : `<span class="badge badge-red">${esc(j.status)}</span>`;
                const durSec = (j.duration_ms !== undefined && j.duration_ms !== null)
                    ? (Number(j.duration_ms) / 1000)
                    : Number(j.duration_sec || 0);
                return `
                <tr>
                    <td style="font-weight:700;color:var(--cyan);">#${jobId}</td>
                    <td style="font-weight:700;">${esc(j.hostname)}</td>
                    <td>${esc(j.before_commit || '--')} &#x2794; <span style="color:var(--emerald);font-weight:700;">${esc(j.after_commit || '--')}</span></td>
                    <td>${statusBadge}</td>
                    <td>${durSec.toFixed(2)}s</td>
                    <td class="mono-dim">${esc(j.created_at)}</td>
                    <td>
                        <button class="btn btn-sm btn-cyan" data-action="view-ota-log" data-job-id="${jobId}">View Log</button>
                    </td>
                </tr>`;
            }).join('');

            if (!g_selectedOtaJobId && jobs.length > 0) {
                g_selectedOtaJobId = jobs[0].id;
            }
            const activeJob = jobs.find(j => Number(j.id) === Number(g_selectedOtaJobId)) || jobs[0];
            if (activeJob) {
                const viewer = document.getElementById('ota-log-viewer');
                if (viewer) {
                    const activeDurSec = (activeJob.duration_ms !== undefined && activeJob.duration_ms !== null)
                        ? (Number(activeJob.duration_ms) / 1000)
                        : Number(activeJob.duration_sec || 0);
                    viewer.textContent = `[OTA JOB #${activeJob.id} // ${activeJob.hostname} (${activeJob.ip_address}) // ${activeJob.created_at}]\n` +
                        `Status: ${activeJob.status} | Commit: ${activeJob.before_commit} -> ${activeJob.after_commit} | Duration: ${activeDurSec.toFixed(2)}s\n` +
                        `--------------------------------------------------------------------------------\n` +
                        (activeJob.log_output || 'No output.');
                }
            }
        }
    }

    const auditTbody = document.getElementById('audit-events-tbody');
    if (auditTbody) {
        auditTbody.innerHTML = audits.map(a => `
            <tr>
                <td class="mono-dim">${esc(a.ts || a.created_at)}</td>
                <td><span class="badge badge-cyan">${esc(a.category)}</span></td>
                <td style="font-weight:700;">${esc(a.node_name || a.target)}</td>
                <td class="mono-dim">${esc(a.actor || 'system')}</td>
                <td>${esc(a.summary)}</td>
            </tr>
        `).join('');
    }
}

function viewOtaJobLog(jobId) {
    g_selectedOtaJobId = Number(jobId);
    renderOtaTab();
}

async function checkOtaAlignment() {
    toast('Checking Git commit alignment across all fleet nodes...');
    try {
        const res = await apiCall('/api/ota/check', 'POST', {});
        const isAligned = (res.all_aligned !== undefined) ? res.all_aligned : !!res.aligned;
        const refCommit = res.origin_main_commit || res.reference_commit || '--';
        if (isAligned) {
            toast(`All online nodes aligned at commit ${refCommit}.`);
        } else {
            toast(`Commit drift detected on ${res.drifted_count || 0} node(s) vs ${refCommit}!`, 'err');
        }
    } catch (e) {
        toast('Alignment check failed: ' + e.message, 'err');
    }
}

async function triggerOta(target) {
    const label = target === 'ALL' ? 'ALL online fleet nodes (Rolling Update)' : target;
    if (!confirm(`Trigger Forgejo git pull + ./build_mech_dlang.sh + service restart on ${label}?`)) return;
    toast(`Executing OTA rebuild on ${label}...`);
    try {
        const res = await apiCall('/api/ota/trigger', 'POST', { target });
        if (res.ok) {
            toast(`OTA rebuild PASS on ${label}.`);
        } else {
            toast(`OTA rebuild reported issues on ${label}. Check OTA build log.`, 'err');
        }
        switchTab('tab-ota');
    } catch (e) {
        toast('OTA trigger failed: ' + e.message, 'err');
    }
}

// ============================================================================
// DELEGATED EVENT DISPATCHERS (Zero inline JS string-breakout XSS — [CRIT-03])
// ============================================================================
document.addEventListener('click', event => {
    const btn = event.target && event.target.closest ? event.target.closest('[data-action]') : null;
    if (!btn) return;
    const action = btn.dataset.action;
    switch (action) {
        case 'plc-control':
            controlPlc(btn.dataset.uuid, btn.dataset.plcAction);
            break;
        case 'open-inspector':
            openInspectorModal(btn.dataset.uuid);
            break;
        case 'scan-inspect-node':
            closeScanModal();
            openInspectorModal(btn.dataset.uuid);
            break;
        case 'enroll-node':
            enrollSingleNode(btn.dataset.uuid);
            break;
        case 'delete-node':
            deleteNode(btn.dataset.uuid, btn.dataset.hostname);
            break;
        case 'pull-node-snapshot':
            pullSingleNodeSnapshot(btn.dataset.uuid, btn.dataset.hostname);
            break;
        case 'trigger-ota':
            triggerOta(btn.dataset.uuid);
            break;
        case 'write-gvl':
            writeGlobalValue(btn.dataset.uuid, btn.dataset.key, btn.dataset.inputId);
            break;
        case 'call-rpc':
            callRemoteRpc(btn.dataset.uuid, btn.dataset.block, btn.dataset.inputId);
            break;
        case 'diff-select':
            selectSnapForDiff(Number(btn.dataset.snapId), btn.dataset.side);
            break;
        case 'rollback-node':
            quickRollbackNode(Number(btn.dataset.snapId), btn.dataset.uuid, btn.dataset.hostname);
            break;
        case 'delete-snapshot':
            deleteSnapshot(Number(btn.dataset.snapId));
            break;
        case 'view-ota-log':
            viewOtaJobLog(Number(btn.dataset.jobId));
            break;
        case 'refresh-blackbox':
            loadNodeBlackbox(btn.dataset.uuid, true);
            break;
        default:
            break;
    }
});

document.addEventListener('change', event => {
    const el = event.target && event.target.closest ? event.target.closest('[data-change-action]') : null;
    if (!el) return;
    const action = el.dataset.changeAction;
    const uuid = el.dataset.uuid;
    switch (action) {
        case 'nic-role':
            updateNodeNicRole(uuid, el.dataset.nic, el.value);
            break;
        case 'wg-ip':
            updateNodeWgConfig(uuid, { wg_ip: el.value });
            break;
        case 'node-role':
            updateNodeRole(uuid, el.value);
            break;
        case 'encryption-mode':
            updateNodeWgConfig(uuid, { encryption_mode: el.value });
            break;
        case 'approval-status':
            updateNodeWgConfig(uuid, { approval_status: el.value });
            break;
        default:
            break;
    }
});

window.addEventListener('DOMContentLoaded', async () => {
    try {
        const authRes = await fetch('/api/auth/status', { credentials: 'same-origin' });
        const authData = await authRes.json();
        if (authData && authData.require_ui_login && !authData.authenticated) {
            openLoginModal();
        }
    } catch (_) {}
    fetchState();
    g_pollTimer = setInterval(fetchState, 4000);
});
