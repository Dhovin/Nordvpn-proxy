(() => {
  'use strict';

  const $ = (id) => document.getElementById(id);

  const state = {
    authenticated: false,
    passwordRequired: false,
    locationsLoaded: false,
    pendingCountry: '',
    logPaused: false,
    logEntries: [],
    logSource: null,
    pollTimer: null,
    revokeTarget: null,
    statusDirty: false,
  };

  async function api(path, options = {}) {
    const headers = Object.assign({ 'X-Portal-UI': '1' }, options.headers || {});
    if (options.body && typeof options.body === 'object') {
      headers['Content-Type'] = 'application/json';
      options.body = JSON.stringify(options.body);
    }
    const resp = await fetch(path, Object.assign({}, options, {
      headers,
      credentials: 'same-origin',
    }));
    const ct = resp.headers.get('content-type') || '';
    const data = ct.includes('application/json') ? await resp.json() : await resp.text();
    if (!resp.ok) {
      const msg = (data && data.error) ? data.error : `Request failed (${resp.status})`;
      const err = new Error(msg);
      err.status = resp.status;
      throw err;
    }
    return data;
  }

  let toastTimer = null;
  function showToast(message, kind = 'ok') {
    const el = $('toast');
    el.textContent = message;
    el.dataset.kind = kind;
    el.hidden = false;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => { el.hidden = true; }, 4500);
  }

  function formatBps(bps) {
    if (!bps || bps < 1000) return `${bps || 0} bps`;
    if (bps < 1_000_000) return `${(bps / 1000).toFixed(1)} kbps`;
    if (bps < 1_000_000_000) return `${(bps / 1_000_000).toFixed(2)} Mbps`;
    return `${(bps / 1_000_000_000).toFixed(2)} Gbps`;
  }

  function formatBytes(bytes) {
    if (!bytes) return '0 B';
    const units = ['B', 'KB', 'MB', 'GB', 'TB'];
    let val = bytes;
    let idx = 0;
    while (val >= 1024 && idx < units.length - 1) {
      val /= 1024;
      idx++;
    }
    return `${val.toFixed(idx === 0 ? 0 : 1)} ${units[idx]}`;
  }

  function formatTime(iso) {
    if (!iso) return 'Never';
    const d = new Date(iso);
    return Number.isNaN(d.getTime()) ? '—' : d.toLocaleString();
  }

  function setBadge(el, text, kind) {
    el.textContent = text;
    el.className = `badge badge-${kind}`;
  }

  // ---- Tabs (with hidden="until-found" + beforematch sync) ----
  const tabs = Array.from(document.querySelectorAll('[role="tab"]'));
  const panels = Array.from(document.querySelectorAll('[role="tabpanel"]'));

  function selectTab(selectedTab) {
    tabs.forEach((t, idx) => {
      const active = t === selectedTab;
      t.setAttribute('aria-selected', String(active));
      const panel = panels[idx];
      if (active) {
        panel.hidden = false;
        panel.tabIndex = 0;
      } else {
        panel.hidden = 'until-found';
        panel.removeAttribute('tabindex');
      }
    });

    if (selectedTab.id === 'tab-diagnostics') loadDiagnostics(false);
    if (selectedTab.id === 'tab-logs') ensureLogStream();
    if (selectedTab.id === 'tab-keys') loadKeys();
  }

  tabs.forEach((t) => {
    t.addEventListener('click', () => selectTab(t));
    t.addEventListener('keydown', (e) => {
      const idx = tabs.indexOf(t);
      if (e.key === 'ArrowRight') {
        e.preventDefault();
        const next = tabs[(idx + 1) % tabs.length];
        next.focus();
        selectTab(next);
      } else if (e.key === 'ArrowLeft') {
        e.preventDefault();
        const prev = tabs[(idx - 1 + tabs.length) % tabs.length];
        prev.focus();
        selectTab(prev);
      }
    });
  });

  panels.forEach((panel, idx) => {
    panel.addEventListener('beforematch', () => selectTab(tabs[idx]));
  });

  // ---- Status & Overview ----
  async function loadStatus() {
    try {
      const snap = await api('/api/v1/status');
      renderStatus(snap);
    } catch (err) {
      if (err.status === 401) {
        try {
          const sess = await api('/api/v1/auth/session');
          state.passwordRequired = !!sess.password_required;
          state.authenticated = !!sess.authenticated;
          if (state.passwordRequired && !state.authenticated) {
            showLogin();
          }
        } catch {
          showToast('Unable to refresh session.', 'error');
        }
      }
    }
  }

  function renderStatus(snap) {
    const vpn = snap.vpn || {};
    const pill = $('vpn-status-pill');
    const lbl = $('vpn-status-label');

    if (snap.maintenance) {
      pill.dataset.state = 'updating';
      lbl.textContent = 'Maintenance / Updating';
    } else if (snap.manual_paused) {
      pill.dataset.state = 'paused';
      lbl.textContent = 'Paused (Disconnected)';
    } else if (vpn.connected) {
      pill.dataset.state = 'connected';
      lbl.textContent = 'Connected';
    } else {
      pill.dataset.state = 'disconnected';
      lbl.textContent = vpn.state || 'Disconnected';
    }

    const exitIP = (snap.geo && snap.geo.ip) || vpn.server_ip || '—';
    $('exit-ip-pill').textContent = `Exit IP: ${exitIP}`;

    const locParts = [vpn.city, vpn.country].filter(Boolean);
    const subline = locParts.length
      ? `${locParts.join(', ')} · ${vpn.hostname || 'NordLynx'} · ${vpn.protocol || vpn.technology || ''}`
      : (vpn.connected ? (vpn.hostname || 'Tunnel active') : 'Tunnel inactive');
    $('header-subline').textContent = subline;

    // Cards
    setBadge($('card-vpn-badge'), vpn.connected ? 'UP' : (snap.maintenance ? 'MAINT' : 'DOWN'), vpn.connected ? 'ok' : (snap.maintenance ? 'warn' : 'fail'));
    $('vpn-location').textContent = locParts.join(', ') || '—';
    $('vpn-hostname').textContent = vpn.hostname || '—';
    $('vpn-iface').textContent = snap.interface ? `${snap.interface} (${snap.interface_ip || 'no IP'})` : '—';
    $('vpn-uptime').textContent = vpn.uptime || `${snap.uptime_seconds || 0}s`;

    const p = snap.privoxy || {};
    setBadge($('card-privoxy-badge'), p.running ? 'UP' : 'DOWN', p.running ? 'ok' : 'fail');
    $('privoxy-pid').textContent = p.pid || '—';
    $('privoxy-restarts').textContent = String(p.restarts || 0);
    $('active-conns').textContent = String(snap.active_proxy_connections || 0);

    const g = snap.gost || {};
    setBadge($('card-gost-badge'), g.running ? 'UP' : 'DOWN', g.running ? 'ok' : 'fail');
    $('gost-mode').textContent = g.mode || '—';
    $('gost-pid').textContent = g.pid || '—';
    $('gost-restarts').textContent = String(g.restarts || 0);

    // Throughput & Sparkline
    $('rate-rx').textContent = formatBps(snap.rx_bps);
    $('rate-tx').textContent = formatBps(snap.tx_bps);
    $('total-transfer').textContent = `Total: ↓ ${formatBytes(snap.rx_bytes_total)} / ↑ ${formatBytes(snap.tx_bytes_total)}`;
    renderSparkline(snap.throughput_history || []);

    // Persisted badge
    $('persisted-badge').hidden = !snap.has_persisted_target;

    // Settings toggles
    const s = snap.settings || {};
    $('tgl-killswitch').checked = !!s.killswitch;
    $('tgl-tpl').checked = !!s.threat_protection_lite;
    $('tgl-pq').checked = !!s.post_quantum;

    // Auto-update status (don't overwrite form inputs while user is editing them)
    const au = snap.auto_update || {};
    const rawVer = (au.installed_version || 'Unknown').replace(/^NordVPN Version\s+/i, '');
    $('update-status-text').textContent = `NordVPN ${rawVer} · ${au.status_summary || ''}`;
    if (au.updating) {
      setBadge($('update-badge'), 'Updating', 'warn');
    } else if (au.update_available && !au.traffic_idle && au.policy && au.policy.postpone_active && au.within_window) {
      setBadge($('update-badge'), 'Postponed', 'warn');
    } else if (au.update_available) {
      setBadge($('update-badge'), 'Update Ready', 'warn');
    } else {
      setBadge($('update-badge'), 'Current', 'ok');
    }

    if (!state.statusDirty && au.policy) {
      $('au-enabled').checked = !!au.policy.enabled;
      $('au-start').value = au.policy.window_start || '03:00';
      $('au-end').value = au.policy.window_end || '05:00';
      $('au-postpone').checked = !!au.policy.postpone_active;
      $('au-idle-min').value = String(au.policy.idle_minutes || 5);
      $('au-idle-kbps').value = String(au.policy.idle_max_kbps || 128);
    }

    // Seed country select default once locations load
    if (snap.active_target && snap.active_target.country && !state.pendingCountry) {
      state.pendingCountry = snap.active_target.country;
    }
    if (!state.locationsLoaded) {
      loadLocations(snap.active_target || {});
    }
  }

  function renderSparkline(samples) {
    const rxEl = $('spark-rx');
    const txEl = $('spark-tx');
    if (!samples.length) {
      rxEl.setAttribute('points', '');
      txEl.setAttribute('points', '');
      return;
    }
    const maxVal = Math.max(10000, ...samples.map((s) => Math.max(s.rx_bps || 0, s.tx_bps || 0)));
    const w = 600;
    const h = 104;
    const step = samples.length > 1 ? w / (samples.length - 1) : w;
    const toPts = (key) => samples.map((s, i) => {
      const x = (i * step).toFixed(1);
      const y = (h - ((s[key] || 0) / maxVal) * (h - 8) - 2).toFixed(1);
      return `${x},${y}`;
    }).join(' ');
    rxEl.setAttribute('points', toPts('rx_bps'));
    txEl.setAttribute('points', toPts('tx_bps'));
  }

  async function loadLocations(activeTarget = {}) {
    state.locationsLoaded = true;
    try {
      const locs = await api('/api/v1/locations');
      const countrySel = $('sel-country');
      countrySel.replaceChildren();
      (locs.countries || []).forEach((c) => {
        const opt = document.createElement('option');
        opt.value = c;
        opt.textContent = c.replaceAll('_', ' ');
        if (activeTarget.country && c.toLowerCase() === activeTarget.country.toLowerCase()) {
          opt.selected = true;
        }
        countrySel.appendChild(opt);
      });

      const groupSel = $('sel-group');
      groupSel.replaceChildren();
      const std = document.createElement('option');
      std.value = '';
      std.textContent = 'Standard';
      groupSel.appendChild(std);
      (locs.groups || []).forEach((g) => {
        const opt = document.createElement('option');
        opt.value = g;
        opt.textContent = g.replaceAll('_', ' ');
        if (activeTarget.group && g.toLowerCase() === activeTarget.group.toLowerCase()) {
          opt.selected = true;
        }
        groupSel.appendChild(opt);
      });

      if (countrySel.value) {
        await loadCities(countrySel.value, activeTarget.city || '');
      }
    } catch {
      state.locationsLoaded = false;
    }
  }

  async function loadCities(country, selectedCity = '') {
    const citySel = $('sel-city');
    citySel.replaceChildren();
    const anyOpt = document.createElement('option');
    anyOpt.value = '';
    anyOpt.textContent = 'Any city';
    citySel.appendChild(anyOpt);
    if (!country) return;
    try {
      const res = await api(`/api/v1/locations?country=${encodeURIComponent(country)}`);
      (res.cities || []).forEach((city) => {
        const opt = document.createElement('option');
        opt.value = city;
        opt.textContent = city.replaceAll('_', ' ');
        if (selectedCity && city.toLowerCase() === selectedCity.toLowerCase()) {
          opt.selected = true;
        }
        citySel.appendChild(opt);
      });
    } catch {
      // Ignore transient city fetch failures
    }
  }

  $('sel-country').addEventListener('change', (e) => loadCities(e.target.value));

  $('connect-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const btn = $('btn-connect');
    btn.disabled = true;
    try {
      await api('/api/v1/vpn/connect', {
        method: 'POST',
        body: {
          country: $('sel-country').value,
          city: $('sel-city').value,
          group: $('sel-group').value,
          persist: $('chk-persist').checked,
        },
      });
      showToast('Connected to selected VPN target.');
      await loadStatus();
    } catch (err) {
      showToast(err.message, 'error');
    } finally {
      btn.disabled = false;
    }
  });

  $('btn-reconnect').addEventListener('click', async () => {
    $('btn-reconnect').disabled = true;
    try {
      await api('/api/v1/vpn/reconnect', { method: 'POST' });
      showToast('Reconnected VPN tunnel.');
      await loadStatus();
    } catch (err) {
      showToast(err.message, 'error');
    } finally {
      $('btn-reconnect').disabled = false;
    }
  });

  const dlgDisconnect = $('dlg-disconnect');
  $('btn-disconnect').addEventListener('click', () => dlgDisconnect.showModal());
  dlgDisconnect.addEventListener('close', async () => {
    const val = dlgDisconnect.returnValue;
    dlgDisconnect.returnValue = '';
    if (val !== 'confirm') return;
    try {
      await api('/api/v1/vpn/disconnect', { method: 'POST' });
      showToast('VPN disconnected (killswitch remains active if enabled).');
      await loadStatus();
    } catch (err) {
      showToast(err.message, 'error');
    }
  });

  document.querySelectorAll('[data-restart-proxy]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const target = btn.dataset.restartProxy;
      btn.disabled = true;
      try {
        await api('/api/v1/proxies/restart', { method: 'POST', body: { target } });
        showToast(`Restarted ${target} proxy.`);
        setTimeout(loadStatus, 1200);
      } catch (err) {
        showToast(err.message, 'error');
      } finally {
        btn.disabled = false;
      }
    });
  });

  document.querySelectorAll('[data-vpn-setting]').forEach((chk) => {
    chk.addEventListener('change', async () => {
      const setting = chk.dataset.vpnSetting;
      const enabled = chk.checked;
      chk.disabled = true;
      try {
        await api('/api/v1/vpn/settings', { method: 'POST', body: { setting, enabled } });
        showToast(`${setting} set to ${enabled ? 'ON' : 'OFF'}.`);
        await loadStatus();
      } catch (err) {
        chk.checked = !enabled;
        showToast(err.message, 'error');
      } finally {
        chk.disabled = false;
      }
    });
  });

  // ---- Smart Auto-Update ----
  const auForm = $('autoupdate-form');
  auForm.addEventListener('input', () => { state.statusDirty = true; });
  auForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      await api('/api/v1/autoupdate', {
        method: 'PUT',
        body: {
          enabled: $('au-enabled').checked,
          window_start: $('au-start').value,
          window_end: $('au-end').value,
          postpone_active: $('au-postpone').checked,
          idle_minutes: Number($('au-idle-min').value) || 5,
          idle_max_kbps: Number($('au-idle-kbps').value) || 128,
        },
      });
      state.statusDirty = false;
      showToast('Auto-update schedule & activity policy saved.');
      await loadStatus();
    } catch (err) {
      showToast(err.message, 'error');
    }
  });

  $('btn-check-update').addEventListener('click', async () => {
    const btn = $('btn-check-update');
    btn.disabled = true;
    try {
      const res = await api('/api/v1/autoupdate/check', { method: 'POST' });
      showToast(res.status_summary || 'Update check complete.');
      await loadStatus();
    } catch (err) {
      showToast(err.message, 'error');
    } finally {
      btn.disabled = false;
    }
  });

  $('btn-apply-update').addEventListener('click', async () => {
    const btn = $('btn-apply-update');
    btn.disabled = true;
    try {
      const res = await api('/api/v1/autoupdate/apply', { method: 'POST' });
      showToast(res.message || 'Leak-safe update started.');
      setTimeout(loadStatus, 1500);
    } catch (err) {
      showToast(err.message, 'error');
    } finally {
      btn.disabled = false;
    }
  });

  // ---- Diagnostics ----
  async function loadDiagnostics(runFresh) {
    const btn = $('btn-run-diag');
    btn.disabled = true;
    try {
      const rep = runFresh
        ? await api('/api/v1/diagnostics/run', { method: 'POST' })
        : await api('/api/v1/diagnostics');
      renderDiagnostics(rep);
    } catch (err) {
      showToast(err.message, 'error');
    } finally {
      btn.disabled = false;
    }
  }

  function renderDiagnostics(rep) {
    $('diag-meta').textContent = `Last run: ${formatTime(rep.generated_at)} · Overall: ${(rep.overall || '').toUpperCase()} · Exit IP: ${rep.exit_ip || '—'}`;
    const grid = $('diag-grid');
    grid.replaceChildren();
    (rep.checks || []).forEach((c) => {
      const card = document.createElement('article');
      card.className = 'card diag-card';
      const head = document.createElement('div');
      head.className = 'card-head';
      const title = document.createElement('h3');
      title.textContent = c.name;
      const badge = document.createElement('span');
      const kind = c.status === 'pass' ? 'ok' : (c.status === 'warn' ? 'warn' : 'fail');
      setBadge(badge, `${c.status}${c.latency_ms ? ` · ${c.latency_ms}ms` : ''}`, kind);
      head.append(title, badge);

      const summary = document.createElement('p');
      summary.textContent = c.summary || '';
      card.append(head, summary);

      if (c.details) {
        const details = document.createElement('p');
        details.className = 'muted small mono';
        details.textContent = c.details;
        card.appendChild(details);
      }
      grid.appendChild(card);
    });
  }

  $('btn-run-diag').addEventListener('click', () => loadDiagnostics(true));
  $('btn-download-diag').addEventListener('click', () => {
    window.location.href = '/api/v1/diagnostics?download=1';
  });

  // ---- Live Logs (SSE) ----
  async function ensureLogStream() {
    if (!state.logEntries.length) {
      try {
        const res = await api('/api/v1/logs?limit=250');
        state.logEntries = res.entries || [];
        renderLogs();
      } catch { /* ignore */ }
    }
    if (state.logSource) return;
    const es = new EventSource('/api/v1/logs/stream');
    state.logSource = es;
    es.onmessage = (evt) => {
      if (state.logPaused) return;
      try {
        const entry = JSON.parse(evt.data);
        state.logEntries.push(entry);
        if (state.logEntries.length > 1000) state.logEntries.shift();
        renderLogs();
      } catch { /* ignore */ }
    };
    es.onerror = () => {
      es.close();
      state.logSource = null;
    };
  }

  function renderLogs() {
    const src = $('log-source').value;
    const q = $('log-search').value.trim().toLowerCase();
    const filtered = state.logEntries.filter((e) => {
      if (src !== 'all' && e.source !== src) return false;
      if (q && !e.message.toLowerCase().includes(q) && !e.source.includes(q)) return false;
      return true;
    });
    const viewer = $('log-viewer');
    const nearBottom = viewer.scrollTop + viewer.clientHeight >= viewer.scrollHeight - 48;
    viewer.textContent = filtered.map((e) => {
      const ts = new Date(e.timestamp).toLocaleTimeString();
      return `[${ts}] [${(e.source || 'portal').toUpperCase()}] ${e.message}`;
    }).join('\n');
    if (nearBottom) viewer.scrollTop = viewer.scrollHeight;
  }

  $('log-source').addEventListener('change', renderLogs);
  $('log-search').addEventListener('input', renderLogs);
  $('btn-log-pause').addEventListener('click', () => {
    state.logPaused = !state.logPaused;
    $('btn-log-pause').textContent = state.logPaused ? 'Resume Stream' : 'Pause Stream';
  });
  $('btn-log-copy').addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText($('log-viewer').textContent);
      showToast('Copied visible logs to clipboard.');
    } catch {
      showToast('Clipboard copy failed.', 'error');
    }
  });

  // ---- API Keys ----
  async function loadKeys() {
    try {
      const data = await api('/api/v1/keys');
      $('tgl-require-key').checked = !!data.require_external_api_key;
      const tbody = $('keys-tbody');
      tbody.replaceChildren();
      const keys = data.keys || [];
      if (!keys.length) {
        const tr = document.createElement('tr');
        const td = document.createElement('td');
        td.colSpan = 5;
        td.className = 'muted';
        td.textContent = 'No external API keys generated yet.';
        tr.appendChild(td);
        tbody.appendChild(tr);
        return;
      }
      keys.forEach((k) => {
        const tr = document.createElement('tr');
        const nameTd = document.createElement('td');
        nameTd.dataset.label = 'Name';
        nameTd.textContent = k.name;

        const prefixTd = document.createElement('td');
        prefixTd.dataset.label = 'Prefix';
        prefixTd.className = 'mono';
        prefixTd.textContent = `${k.prefix}…`;

        const createdTd = document.createElement('td');
        createdTd.dataset.label = 'Created';
        createdTd.textContent = formatTime(k.created_at);

        const usedTd = document.createElement('td');
        usedTd.dataset.label = 'Last Used';
        usedTd.textContent = formatTime(k.last_used_at);

        const actTd = document.createElement('td');
        actTd.dataset.label = 'Action';
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'btn btn-danger-outline btn-sm';
        btn.textContent = 'Revoke';
        btn.addEventListener('click', () => {
          state.revokeTarget = k;
          $('revoke-key-name').textContent = k.name;
          $('dlg-revoke-key').showModal();
        });
        actTd.appendChild(btn);

        tr.append(nameTd, prefixTd, createdTd, usedTd, actTd);
        tbody.appendChild(tr);
      });
    } catch (err) {
      showToast(err.message, 'error');
    }
  }

  const dlgNewKey = $('dlg-new-key');
  dlgNewKey.addEventListener('close', () => {
    $('new-key-value').textContent = '';
    $('new-key-curl').textContent = '';
    dlgNewKey.returnValue = '';
  });

  $('key-create-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const nameInput = $('key-name');
    const name = nameInput.value.trim();
    if (!name) return;
    try {
      const res = await api('/api/v1/keys', { method: 'POST', body: { name } });
      nameInput.value = '';
      $('new-key-value').textContent = res.token;
      $('new-key-curl').textContent = `curl -H "X-API-Key: ${res.token}" ${window.location.origin}/api/v1/diagnostics`;
      dlgNewKey.showModal();
      await loadKeys();
    } catch (err) {
      showToast(err.message, 'error');
    }
  });

  $('btn-copy-new-key').addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText($('new-key-value').textContent);
      showToast('API key copied to clipboard.');
    } catch {
      showToast('Clipboard copy failed.', 'error');
    }
  });

  const dlgRevoke = $('dlg-revoke-key');
  dlgRevoke.addEventListener('close', async () => {
    const val = dlgRevoke.returnValue;
    dlgRevoke.returnValue = '';
    if (val !== 'revoke' || !state.revokeTarget) return;
    try {
      await api(`/api/v1/keys/${encodeURIComponent(state.revokeTarget.id)}`, { method: 'DELETE' });
      showToast(`Revoked key "${state.revokeTarget.name}".`);
      state.revokeTarget = null;
      await loadKeys();
    } catch (err) {
      showToast(err.message, 'error');
    }
  });

  $('tgl-require-key').addEventListener('change', async (e) => {
    const checked = e.target.checked;
    try {
      await api('/api/v1/keys/policy', { method: 'PATCH', body: { require_external_api_key: checked } });
      showToast(checked ? 'External API key enforcement enabled.' : 'External LAN read access allowed.');
    } catch (err) {
      e.target.checked = !checked;
      showToast(err.message, 'error');
    }
  });

  // ---- Auth / Init ----
  function showLogin() {
    if (!state.passwordRequired) return;
    clearInterval(state.pollTimer);
    $('app-shell').hidden = true;
    $('login-screen').hidden = false;
  }

  function showApp() {
    $('login-screen').hidden = true;
    $('app-shell').hidden = false;
    $('btn-logout').hidden = !state.passwordRequired;
    loadStatus();
    clearInterval(state.pollTimer);
    state.pollTimer = setInterval(loadStatus, 5000);
  }

  $('login-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const errEl = $('login-error');
    errEl.hidden = true;
    try {
      await api('/api/v1/auth/login', {
        method: 'POST',
        body: {
          username: $('login-username').value,
          password: $('login-password').value,
        },
      });
      $('login-password').value = '';
      showApp();
    } catch (err) {
      errEl.textContent = err.message;
      errEl.hidden = false;
    }
  });

  $('btn-logout').addEventListener('click', async () => {
    await api('/api/v1/auth/logout', { method: 'POST' });
    showLogin();
  });

  async function init() {
    try {
      const sess = await api('/api/v1/auth/session');
      state.passwordRequired = !!sess.password_required;
      state.authenticated = !!sess.authenticated;
      $('version-badge').textContent = sess.version || 'v28';
      if (state.passwordRequired && !state.authenticated) {
        showLogin();
      } else {
        showApp();
      }
    } catch {
      showApp();
      showToast('Failed to reach portal API. Retrying…', 'error');
    }
  }

  init();
})();
