/* global acquireVsCodeApi */
(function () {
  'use strict';
  const vscode = acquireVsCodeApi();
  const app = document.getElementById('app');

  let state = {
    name: '',
    summary: null,
    pageSize: 100,
    page: 0,
    total: 0,
    rows: [],
    selected: null,
    tab: 'items',
    req: 0,
  };

  function esc(s) {
    return String(s == null ? '' : s)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  function post(msg) {
    state.req += 1;
    vscode.postMessage({ ...msg, req: state.req });
  }

  function fmtSize(n) {
    if (n >= 1048576) return `${(n / 1048576).toFixed(1)} MB`;
    if (n >= 1024) return `${(n / 1024).toFixed(1)} KB`;
    return `${n} B`;
  }

  function renderShell() {
    const s = state.summary;
    const m = s.meta || {};
    const errChip = s.findingErrors > 0 ? `<span class="chip bad"><b>Errors:</b> ${s.findingErrors}</span>` : '<span class="chip"><b>Errors:</b> 0</span>';
    const warnChip = s.findingWarnings > 0 ? `<span class="chip warn"><b>Warnings:</b> ${s.findingWarnings}</span>` : '';

    app.innerHTML = `
      <div class="top">
        <div class="title">
          <span class="name">${esc(state.name)}</span>
          <span class="kind">${esc(m.format)} · ${esc(m.duration || '')} · ${fmtSize(s.fileSize)} · 100% offline</span>
        </div>
        <div class="summary">
          <span class="chip"><b>Hotspots:</b> ${s.hotspotCount}</span>
          <span class="chip"><b>Runtime/Waits:</b> ${s.runtimeCount}</span>
          ${errChip}${warnChip}
        </div>
        <div class="toolbar">
          <input id="q" type="search" placeholder="Filter by function, module path or rule..." />
          <select id="kindFilter">
            <option value="">All entries</option>
            <option value="hotspot">Hotspots &amp; Functions</option>
            <option value="runtime">Runtime &amp; Waits</option>
            <option value="findings">With Findings</option>
          </select>
          <button id="filterBtn" type="button">Filter</button>
          <span class="sep"></span>
          <div id="protools"></div>
        </div>
        <div class="tabs">
          <button class="tab on" data-tab="items" type="button">All (${s.rowCount})</button>
          <button class="tab" data-tab="hotspots" type="button">Hotspots &amp; Functions (${s.hotspotCount})</button>
          <button class="tab" data-tab="runtime" type="button">Runtime &amp; Waits (${s.runtimeCount})</button>
          <button class="tab" data-tab="findings" type="button">Findings (${(s.findings || []).length})</button>
        </div>
        <div id="hint" class="hint"></div>
      </div>
      <div class="main">
        <div id="leftPane" class="tablewrap"></div>
        <div id="detail" class="detail"><p class="muted">Select a Python function, stack frame or memory site to inspect timings, call counts and findings.</p></div>
      </div>
      <div class="pager">
        <button id="prev" type="button">Prev</button>
        <span id="pageInfo"></span>
        <button id="next" type="button">Next</button>
      </div>
    `;

    const q = document.getElementById('q');
    const kSel = document.getElementById('kindFilter');
    const runFilter = () => {
      state.page = 0;
      post({ type: 'filter', filter: { text: q.value, kind: kSel.value } });
    };
    document.getElementById('filterBtn').addEventListener('click', runFilter);
    q.addEventListener('keydown', (e) => { if (e.key === 'Enter') runFilter(); });
    kSel.addEventListener('change', runFilter);

    document.querySelectorAll('.tab').forEach((btn) => {
      btn.addEventListener('click', () => {
        document.querySelectorAll('.tab').forEach((b) => b.classList.remove('on'));
        btn.classList.add('on');
        state.tab = btn.dataset.tab;
        renderPane();
      });
    });

    document.getElementById('prev').addEventListener('click', () => {
      if (state.page > 0) { state.page -= 1; loadPage(); }
    });
    document.getElementById('next').addEventListener('click', () => {
      if ((state.page + 1) * state.pageSize < state.total) { state.page += 1; loadPage(); }
    });
  }

  function loadPage() {
    post({ type: 'page', from: state.page * state.pageSize, n: state.pageSize });
  }

  function riskClass(risk) {
    if (risk === 'error') return 'bad';
    if (risk === 'warning') return 'warn-text';
    return 'ok';
  }

  function renderTable(rows) {
    const pane = document.getElementById('leftPane');
    if (!rows || !rows.length) {
      pane.innerHTML = '<p class="muted" style="padding:12px">No matching items.</p>';
      return;
    }
    const trs = rows.map((r) => `
      <tr data-idx="${r.index}" class="${state.selected === r.index ? 'sel' : ''}">
        <td>${esc(r.name)} <span class="badge-muted">${esc(r.badge)}</span></td>
        <td>${esc(r.scope)}</td>
        <td>${esc(r.value)}</td>
        <td class="${riskClass(r.risk)}">${esc(r.security)}</td>
        <td class="num">${r.line}</td>
      </tr>
    `).join('');
    pane.innerHTML = `<table id="grid"><thead><tr><th>Function / Site</th><th>Module / Scope</th><th>Timing / Allocation</th><th>Status</th><th class="num">Line</th></tr></thead><tbody>${trs}</tbody></table>`;
    pane.querySelectorAll('tbody tr').forEach((tr) => {
      tr.addEventListener('click', () => {
        state.selected = Number(tr.dataset.idx);
        pane.querySelectorAll('tbody tr').forEach((x) => x.classList.remove('sel'));
        tr.classList.add('sel');
        post({ type: 'detail', index: state.selected });
      });
    });
  }

  function renderFindings(list) {
    const pane = document.getElementById('leftPane');
    if (!list || !list.length) {
      pane.innerHTML = '<p class="ok" style="padding:12px">No performance or security findings detected.</p>';
      return;
    }
    const trs = list.map((f) => `
      <tr>
        <td class="${f.severity === 'error' ? 'bad' : 'warn-text'}">${esc(f.severity.toUpperCase())}</td>
        <td><code>${esc(f.rule)}</code></td>
        <td>${esc(f.scope)}</td>
        <td>${esc(f.message)}</td>
        <td class="num">${f.line}</td>
      </tr>
    `).join('');
    pane.innerHTML = `<table id="grid"><thead><tr><th>Severity</th><th>Rule</th><th>Scope</th><th>Message</th><th class="num">Line</th></tr></thead><tbody>${trs}</tbody></table>`;
  }

  function renderPane() {
    const s = state.summary;
    if (!s) return;
    if (state.tab === 'items') renderTable(state.rows);
    else if (state.tab === 'hotspots') renderTable(s.hotspots || []);
    else if (state.tab === 'runtime') renderTable(s.runtime || []);
    else if (state.tab === 'findings') renderFindings(s.findings || []);
    const info = document.getElementById('pageInfo');
    const prev = document.getElementById('prev');
    const next = document.getElementById('next');
    if (info) {
      const start = state.total ? state.page * state.pageSize + 1 : 0;
      const end = Math.min(state.total, (state.page + 1) * state.pageSize);
      info.textContent = `${start}-${end} of ${state.total}`;
      prev.disabled = state.page <= 0;
      next.disabled = (state.page + 1) * state.pageSize >= state.total;
    }
  }

  function renderDetail(d) {
    const el = document.getElementById('detail');
    if (!el || !d) return;
    const fHtml = (d.findings || []).length
      ? `<div class="attr-head"><b>Findings (${d.findings.length})</b></div><ul>${d.findings.map((f) => `<li class="${f.severity === 'error' ? 'bad' : 'warn-text'}"><code>${esc(f.rule)}</code>: ${esc(f.message)}</li>`).join('')}</ul>`
      : '<p class="ok">No findings on this item.</p>';
    const attrs = Object.entries(d.attrs || {}).map(([k, v]) => `<tr><th>${esc(k)}</th><td>${esc(v)}</td></tr>`).join('');
    el.innerHTML = `
      <div class="dhead"><b>${esc(d.name)}</b><span class="badge-muted">${esc(d.badge)} · Line ${d.line}</span></div>
      ${fHtml}
      <div class="attr-head"><b>Attributes</b></div>
      <table class="splits"><tbody>${attrs}</tbody></table>
      <div class="attr-head"><b>Raw Entry</b></div>
      <pre class="trace">${esc(d.raw)}</pre>
    `;
  }

  window.addEventListener('message', (e) => {
    const m = e.data;
    if (!m || typeof m !== 'object') return;
    if (m.type === 'init') {
      if (m.error) {
        app.innerHTML = `<div class="error"><b>Could not open ${esc(m.name)}:</b> ${esc(m.error)}</div>`;
        return;
      }
      state.name = m.name;
      state.summary = m.summary;
      state.pageSize = m.pageSize || 100;
      state.total = m.total || 0;
      state.rows = m.rows || [];
      renderShell();
      renderPane();
      if (state.rows.length) {
        state.selected = state.rows[0].index;
        post({ type: 'detail', index: state.selected });
      }
    } else if (m.type === 'page') {
      state.total = m.total || 0;
      state.rows = m.rows || [];
      renderPane();
    } else if (m.type === 'detail') {
      renderDetail(m.detail);
    } else if (m.type === 'hint') {
      const h = document.getElementById('hint');
      if (h) h.textContent = m.text || '';
    }
  });

  post({ type: 'ready' });
})();
