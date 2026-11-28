'use strict';
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const {
  parsePyProfile,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildInventoryMarkdown,
  buildInventoryCsv,
} = require('../src/pyprofile');
const { PyProfileViewModel } = require('../src/view');
const { editorHtml, csp } = require('../src/html');

describe('pyprofile parser and auditor', () => {
  it('parses .pstats sample and flags blocking hotspot, call storm, eval/pickle, lock wait and local path leak', () => {
    const raw = fs.readFileSync(path.join(__dirname, '..', 'samples', 'api.pstats'));
    const p = parsePyProfile(raw, 'api.pstats');
    assert.equal(p.meta.format, 'Python cProfile / pstats');
    assert.ok(p.stats.hotspotCount >= 4);
    assert.ok(p.stats.runtimeCount >= 2);
    const rules = new Set(p.findings.map((f) => f.rule));
    assert.ok(rules.has('pyprof-blocking-hotspot'));
    assert.ok(rules.has('pyprof-call-storm'));
    assert.ok(rules.has('pyprof-eval-exec-hotspot'));
    assert.ok(rules.has('pyprof-gil-lock-contention'));
    assert.ok(rules.has('pyprof-local-path-leak'));
  });

  it('parses .pytrace tracemalloc sample and flags large allocation and local path', () => {
    const raw = fs.readFileSync(path.join(__dirname, '..', 'samples', 'worker.pytrace'));
    const p = parsePyProfile(raw, 'worker.pytrace');
    assert.equal(p.meta.format, 'Python tracemalloc Snapshot');
    const rules = new Set(p.findings.map((f) => f.rule));
    assert.ok(rules.has('pyprof-large-allocation'));
    assert.ok(rules.has('pyprof-local-path-leak'));
  });

  it('parses .pyspy folded stack sample and Speedscope JSON', () => {
    const raw = fs.readFileSync(path.join(__dirname, '..', 'samples', 'app.pyspy'));
    const p = parsePyProfile(raw, 'app.pyspy');
    assert.equal(p.meta.format, 'py-spy Folded Stacks');
    assert.ok(p.rows.length === 3);

    const speedscope = JSON.stringify({
      $schema: 'https://www.speedscope.app/file-format-schema.json',
      shared: { frames: [{ name: 'heavy_fn', file: '/Users/dev/app.py', line: 10 }] },
      profiles: [{ unit: 'samples', samples: [[0]], weights: [100] }],
    });
    const ps = parsePyProfile(speedscope, 'cap.pyspy');
    assert.equal(ps.meta.format, 'py-spy Speedscope JSON');
    assert.equal(ps.rows[0].name, 'heavy_fn');
  });

  it('supports view model filtering, audit, diff, CSV/Markdown export and strict CSP', () => {
    const rawA = fs.readFileSync(path.join(__dirname, '..', 'samples', 'api.pstats'));
    const rawB = fs.readFileSync(path.join(__dirname, '..', 'samples', 'worker.pytrace'));
    const pA = parsePyProfile(rawA, 'api.pstats');
    const pB = parsePyProfile(rawB, 'worker.pytrace');
    const vm = new PyProfileViewModel(pA, 'api.pstats', rawA.length);
    assert.ok(vm.count() >= 6);
    assert.ok(vm.setFilter({ kind: 'findings' }) >= 3);
    assert.ok(vm.rows(0, 10).length >= 3);
    assert.ok(vm.detail(0).name);

    assert.match(buildAuditMarkdown([{ fileName: 'api.pstats', parsed: pA }]), /Python Profile & Trace Audit Report/);
    assert.match(buildDiffMarkdown('api.pstats', pA, 'worker.pytrace', pB), /Python Profile Diff/);
    assert.match(buildInventoryMarkdown(pA, 'api.pstats'), /Python Profile Inventory/);
    assert.match(buildInventoryCsv(pA), /^name,scope,kind,badge,value,security,risk,line/m);

    const html = editorHtml({ cspSource: 'vscode-webview://test', script: 'v.js', styleUri: 'v.css', title: 'api.pstats', nonce: 'xyz999' });
    assert.match(html, /script-src 'nonce-xyz999'/);
    assert.match(csp('vscode-webview://test', 'xyz999'), /default-src 'none'/);
  });
});
