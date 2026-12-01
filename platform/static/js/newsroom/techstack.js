// ── TECH STACK MANAGEMENT ────────────────────────────────
const _tsState = { page: 1, pageSize: 50, total: 0 };
let   _tsMap   = {};  // _id → item

const _EXPOSURE_CYCLE  = ['internal', 'public', 'both'];
const _EXPOSURE_LABEL  = { internal: 'Internal', public: 'Public', both: 'Both' };
const _EXPOSURE_COLOR  = {
  internal: 'rgba(56, 189, 248, 0.12)',
  public:   'rgba(248, 113, 113, 0.14)',
  both:     'rgba(245, 158, 11, 0.14)',
};
const _EXPOSURE_BORDER = {
  internal: 'rgba(56, 189, 248, 0.45)',
  public:   'rgba(248, 113, 113, 0.45)',
  both:     'rgba(245, 158, 11, 0.45)',
};
const _EXPOSURE_TEXT   = {
  internal: '#38BDF8',
  public:   '#F87171',
  both:     '#FBBF24',
};
const _EXPOSURE_MULT   = { internal: '1×', public: '1.5×', both: '1.25×' };

const _HOSTING_CYCLE  = ['on_prem', 'cloud', 'saas'];
const _HOSTING_LABEL  = { on_prem: 'On-Prem', cloud: 'Cloud', saas: 'SaaS' };
const _HOSTING_COLOR  = {
  on_prem: 'rgba(167, 139, 250, 0.12)',
  cloud:   'rgba(56, 189, 248, 0.12)',
  saas:    'rgba(52, 211, 153, 0.12)',
};
const _HOSTING_BORDER = {
  on_prem: 'rgba(167, 139, 250, 0.45)',
  cloud:   'rgba(56, 189, 248, 0.45)',
  saas:    'rgba(52, 211, 153, 0.45)',
};
const _HOSTING_TEXT   = {
  on_prem: '#C4B5FD',
  cloud:   '#38BDF8',
  saas:    '#6EE7B7',
};
const _HOSTING_MULT   = { on_prem: '1×', cloud: '1×', saas: '0.8×' };

function _tsExposureBadge(id, exposure) {
  const e = exposure || 'internal';
  const opts = _EXPOSURE_CYCLE.map(v =>
    `<option value="${v}" ${v === e ? 'selected' : ''}>${_EXPOSURE_LABEL[v]} ${_EXPOSURE_MULT[v]}</option>`
  ).join('');
  return `<select
    data-id="${esc(id)}"
    class="ts-badge-select"
    onchange="tsChangeExposure(this)"
    title="Internet exposure — affects CVE adjusted risk score"
    style="background:${_EXPOSURE_COLOR[e]};border:1px solid ${_EXPOSURE_BORDER[e]};color:${_EXPOSURE_TEXT[e]};"
  >${opts}</select>`;
}

async function tsChangeExposure(sel) {
  const id   = sel.dataset.id;
  const next = sel.value;
  const prev = (_tsMap[id] || {}).exposure || 'internal';

  sel.disabled = true;
  try {
    const resp = await fetch(`/api/techstack/${encodeURIComponent(id)}/exposure`, {
      method: 'PATCH',
      headers: _authAndClientHeaders({ 'Content-Type': 'application/json' }),
      body: JSON.stringify({ exposure: next }),
    });
    if (resp.status === 401) { _authFailed(); return; }
    if (!resp.ok) throw new Error(resp.statusText);
    if (_tsMap[id]) _tsMap[id].exposure = next;
    sel.style.background  = _EXPOSURE_COLOR[next];
    sel.style.borderColor = _EXPOSURE_BORDER[next];
    sel.style.color       = _EXPOSURE_TEXT[next];
    _tsStatus(`Exposure updated to "${_EXPOSURE_LABEL[next]}"`, true);
  } catch(e) {
    _tsStatus('Failed to update exposure', false);
    sel.value = prev;
  } finally {
    sel.disabled = false;
  }
}

function _tsVendorCell(id, vendor) {
  return `<input type="text"
    data-id="${esc(id)}"
    value="${esc(vendor || '')}"
    placeholder="—"
    class="ts-vendor-cell-input"
    title="Tech stacks tagged with the same vendor merge into one Draft Email"
    onchange="tsChangeVendor(this)">`;
}

async function tsChangeVendor(input) {
  const id   = input.dataset.id;
  const next = input.value.trim();
  const prev = (_tsMap[id] || {}).vendor || '';

  input.disabled = true;
  try {
    const resp = await fetch(`/api/techstack/${encodeURIComponent(id)}/vendor`, {
      method: 'PATCH',
      headers: _authAndClientHeaders({ 'Content-Type': 'application/json' }),
      body: JSON.stringify({ vendor: next }),
    });
    if (resp.status === 401) { _authFailed(); return; }
    if (!resp.ok) throw new Error(resp.statusText);
    if (_tsMap[id]) _tsMap[id].vendor = next;
    if (typeof _cveTechVendorMap !== 'undefined') {
      _cveTechVendorMap[((_tsMap[id] || {}).name || '').toLowerCase()] = next;
    }
    _tsStatus(next ? `Vendor set to "${next}"` : 'Vendor cleared', true);
  } catch(e) {
    _tsStatus('Failed to update vendor', false);
    input.value = prev;
  } finally {
    input.disabled = false;
  }
}

function _tsHostingBadge(id, hosting) {
  const h = hosting || 'on_prem';
  const opts = _HOSTING_CYCLE.map(v =>
    `<option value="${v}" ${v === h ? 'selected' : ''}>${_HOSTING_LABEL[v]} ${_HOSTING_MULT[v]}</option>`
  ).join('');
  return `<select
    data-id="${esc(id)}"
    class="ts-badge-select"
    onchange="tsChangeHosting(this)"
    title="Hosting model — affects CVE adjusted risk score"
    style="background:${_HOSTING_COLOR[h]};border:1px solid ${_HOSTING_BORDER[h]};color:${_HOSTING_TEXT[h]};"
  >${opts}</select>`;
}

async function tsChangeHosting(sel) {
  const id   = sel.dataset.id;
  const next = sel.value;
  const prev = (_tsMap[id] || {}).hosting_type || 'on_prem';

  sel.disabled = true;
  try {
    const resp = await fetch(`/api/techstack/${encodeURIComponent(id)}/hosting`, {
      method: 'PATCH',
      headers: _authAndClientHeaders({ 'Content-Type': 'application/json' }),
      body: JSON.stringify({ hosting_type: next }),
    });
    if (resp.status === 401) { _authFailed(); return; }
    if (!resp.ok) throw new Error(resp.statusText);
    if (_tsMap[id]) _tsMap[id].hosting_type = next;
    sel.style.background  = _HOSTING_COLOR[next];
    sel.style.borderColor = _HOSTING_BORDER[next];
    sel.style.color       = _HOSTING_TEXT[next];
    _tsStatus(`Hosting updated to "${_HOSTING_LABEL[next]}"`, true);
  } catch(e) {
    _tsStatus('Failed to update hosting', false);
    sel.value = prev;
  } finally {
    sel.disabled = false;
  }
}

async function loadTechStack() {
  const tbody = document.getElementById('ts-tbody');
  tbody.innerHTML = `<tr><td colspan="8" class="ta-td">${loadingHTML()}</td></tr>`;

  try {
    const params = new URLSearchParams({
      page: _tsState.page, page_size: _tsState.pageSize, sort_by: 'name', sort_dir: 'asc',
    });
    const search = document.getElementById('ts-search').value.trim();
    if (search) params.set('search', search);

    const resp = await fetch(`/api/techstack?${params}`, { headers: _authAndClientHeaders() });
    if (!resp.ok) throw new Error(resp.statusText);
    const d = await resp.json();

    _tsState.total = d.total;
    document.getElementById('ts-total').textContent =
      `${d.total} tech stack${d.total !== 1 ? 's' : ''} tracked`;
    document.getElementById('ts-submenu-count').textContent = d.total;

    _tsMap = {};
    if (!d.items.length) {
      tbody.innerHTML = `<tr><td colspan="8" class="ta-td">${emptyHTML('No tech stacks added yet')}</td></tr>`;
    } else {
      const offset = (_tsState.page - 1) * _tsState.pageSize;
      tbody.innerHTML = d.items.map((t, i) => {
        _tsMap[t._id] = t;
        return `<tr>
          <td class="ta-td ta-num">${offset + i + 1}</td>
          <td class="ta-td ta-name">${esc(t.name)}</td>
          <td class="ta-td">${_tsVendorCell(t._id, t.vendor)}</td>
          <td class="ta-td ta-date">${esc(t.added_date)}</td>
          <td class="ta-td"><span class="ta-source-badge">${esc(t.source)}</span></td>
          <td class="ta-td">${_tsExposureBadge(t._id, t.exposure || 'internal')}</td>
          <td class="ta-td">${_tsHostingBadge(t._id, t.hosting_type || 'on_prem')}</td>
          <td class="ta-td ts-action-cell">
            <button class="ta-delete-btn" data-id="${esc(t._id)}"
                    onclick="tsDeleteTech(this.dataset.id)">${ic("x", 11)} REMOVE</button>
            <button class="btn-reset ts-hist-btn" data-id="${esc(t._id)}" data-name="${esc(t.name)}"
                    onclick="tsBackfillHistorical(this.dataset.id, this.dataset.name, this)"
                    title="Fetch CVEs from NVD for the past 180 days">${ic("refresh", 11)} Historical</button>
          </td>
        </tr>`;
      }).join('');
    }
    _renderTSPager();
  } catch(e) {
    console.error('TS load error:', e);
    tbody.innerHTML = `<tr><td colspan="8" class="ta-td">${emptyHTML('Failed to load tech stacks')}</td></tr>`;
  }
}

function _renderTSPager() {
  const totalPages = Math.max(1, Math.ceil(_tsState.total / _tsState.pageSize));
  const el = document.getElementById('ts-pager');
  if (totalPages <= 1) { el.innerHTML = ''; return; }
  el.innerHTML = `<div class="pager" style="display:flex;align-items:center;gap:6px">
    <button class="pager-btn" onclick="tsGoPage(-1)" ${_tsState.page <= 1 ? 'disabled' : ''}>${ic("chevron-left", 12)} Prev</button>
    <span class="pager-info" style="font-family:var(--font-ui);font-size:10.5px;color:var(--text-dim)">PAGE <strong>${_tsState.page}</strong> / ${totalPages}</span>
    <button class="pager-btn" onclick="tsGoPage(1)" ${_tsState.page >= totalPages ? 'disabled' : ''}>Next ${ic("chevron-right", 12)}</button>
  </div>`;
}

async function tsGoPage(delta) {
  const totalPages = Math.ceil(_tsState.total / _tsState.pageSize);
  _tsState.page = Math.min(Math.max(1, _tsState.page + delta), totalPages);
  await loadTechStack();
}

function tsSearchInput() { _tsState.page = 1; loadTechStack(); }

function tsSetPageSize() {
  _tsState.pageSize = parseInt(document.getElementById('ts-page-size').value, 10);
  _tsState.page = 1;
  loadTechStack();
}

function _closeTsPopup() {
  const overlay = document.getElementById('ts-popup-overlay');
  if (!overlay) return;
  overlay.classList.remove('open');
  clearTimeout(overlay._t);
}

function _tsStatus(msg, ok) {
  let overlay = document.getElementById('ts-popup-overlay');
  if (!overlay) {
    overlay = document.createElement('div');
    overlay.id = 'ts-popup-overlay';
    overlay.className = 'modal-overlay ts-popup-overlay';
    overlay.innerHTML = `
      <div class="modal-card ts-popup-card" role="alertdialog" aria-modal="true">
        <div class="ts-popup-icon" id="ts-popup-icon"></div>
        <div class="ts-popup-title" id="ts-popup-title"></div>
        <div class="ts-popup-msg" id="ts-popup-msg"></div>
        <button type="button" class="btn-apply ts-popup-btn" onclick="_closeTsPopup()">OK</button>
      </div>`;
    overlay.addEventListener('click', (e) => {
      if (e.target === overlay) _closeTsPopup();
    });
    document.body.appendChild(overlay);
  }

  const card  = overlay.querySelector('.ts-popup-card');
  const icon  = document.getElementById('ts-popup-icon');
  const title = document.getElementById('ts-popup-title');
  const text  = document.getElementById('ts-popup-msg');

  card.classList.toggle('is-ok', !!ok);
  card.classList.toggle('is-err', !ok);
  icon.innerHTML = ok ? ic('check', 22) : ic('alert-triangle', 22);
  title.textContent = ok ? 'Success' : 'Notice';
  text.textContent = msg;

  overlay.classList.add('open');
  clearTimeout(overlay._t);
  overlay._t = setTimeout(_closeTsPopup, 2200);
}

function tsAddTech() {
  const input        = document.getElementById('ts-input');
  const vendorInput  = document.getElementById('ts-vendor-input');
  const btn          = document.querySelector('#cveview-techstack .ts-add-btn');
  const name         = (input?.value || '').trim();
  const vendor       = (vendorInput?.value || '').trim();
  const exposure     = (document.getElementById('ts-exposure-select')?.value)  || 'internal';
  const hosting_type = (document.getElementById('ts-hosting-select')?.value)  || 'on_prem';
  if (!name) {
    _tsStatus('Please enter a tech stack name', false);
    input?.focus();
    return;
  }

  requireTAAuth(async (password) => {
    const prevLabel = btn ? btn.innerHTML : '+ ADD';
    if (btn) { btn.disabled = true; btn.textContent = 'Adding…'; }
    try {
      const resp = await fetch('/api/techstack', {
        method: 'POST',
        headers: _authAndClientHeaders({ 'Content-Type': 'application/json', 'Authorization': 'Bearer ' + password }),
        body: JSON.stringify({ name, exposure, hosting_type, vendor }),
      });
      if (resp.status === 401) { _authFailed(); return; }
      const d = await resp.json().catch(() => ({}));
      if (!resp.ok) {
        _tsStatus(d.detail || `Failed to add "${name}" (HTTP ${resp.status})`, false);
        return;
      }
      if (d.success) {
        input.value = '';
        if (vendorInput) vendorInput.value = '';
        _tsStatus(`"${name}" added`, true);
        _tsState.page = 1;
        await loadTechStack();
      } else {
        _tsStatus(d.reason === 'duplicate' ? `Cannot add "${name}": already exists` : (d.hint || `Cannot add "${name}"`), false);
      }
    } catch(e) {
      console.error(e);
      _tsStatus('Failed to add tech stack', false);
    } finally {
      if (btn) { btn.disabled = false; btn.innerHTML = prevLabel; }
    }
  });
}

function tsDeleteTech(techId) {
  const t = _tsMap[techId];
  if (!t) return;

  requireTAAuth((password) => {
    showConfirmModal({
      title:   'Remove Tech Stack',
      okLabel: `${ic('x', 12)} Remove`,
      body: `<p style="font-size:13px;color:var(--text);line-height:1.7;margin-bottom:14px">
        Remove <strong style="color:var(--red)">${esc(t.name)}</strong> from tech stack tracking?
      </p>
      <p style="font-size:12px;color:var(--text-dim);font-family:var(--font-ui);line-height:1.7">
        All CVEs found for this tech under your client will also be deleted.
      </p>`,
      onConfirm: async () => {
        try {
          const resp = await fetch(
            `/api/techstack/${encodeURIComponent(techId)}`,
            { method: 'DELETE', headers: _authAndClientHeaders({ 'Authorization': 'Bearer ' + password }) }
          );
          if (resp.status === 401) { _authFailed(); return; }
          const d = await resp.json();
          if (d.success) {
            const cveMsg = d.cves_deleted > 0 ? ` + ${d.cves_deleted} CVE(s) deleted` : '';
            _tsStatus(`"${t.name}" removed${cveMsg}`, true);
            loadTechStack();
            if (typeof loadCvePanel === 'function') loadCvePanel();
          }
        } catch(e) {
          console.error(e);
          _tsStatus('Failed to remove', false);
        }
      },
    });
  });
}

async function tsBackfillHistorical(techId, techName, btn) {
  btn.disabled = true;
  btn.innerHTML = ic('loader', 11);
  try {
    const resp = await fetch(`/api/techstack/${encodeURIComponent(techId)}/backfill-historical`, {
      method: 'POST',
      headers: _authAndClientHeaders(),
    });
    if (resp.status === 401) { _authFailed(); return; }
    if (!resp.ok) throw new Error(resp.statusText);
    _tsStatus(`Historical backfill started for "${techName}" (180 days)`, true);
  } catch(e) {
    _tsStatus(`Backfill failed: ${e.message}`, false);
  } finally {
    btn.disabled = false;
    btn.innerHTML = `${ic('refresh', 11)} Historical`;
  }
}

async function tsBackfillCves(btn) {
  btn.disabled = true;
  btn.innerHTML = `${ic('loader', 11)} Backfilling…`;
  try {
    const resp = await fetch('/api/techstack/backfill-cves', {
      method: 'POST',
      headers: _authAndClientHeaders(),
    });
    if (resp.status === 401) { _authFailed(); return; }
    const d = await resp.json();
    const total = d.total_backfilled || 0;
    _tsStatus(
      total > 0
        ? `Backfilled ${total} CVE(s) across ${Object.keys(d.by_tech || {}).length} tech(s)`
        : 'No new CVEs to backfill (index migration may be needed)',
      total > 0,
    );
    if (total > 0 && typeof loadCvePanel === 'function') loadCvePanel();
  } catch(e) {
    _tsStatus('Backfill failed: ' + e.message, false);
  } finally {
    btn.disabled = false;
    btn.innerHTML = `${ic('refresh', 11)} Backfill CVEs`;
  }
}


