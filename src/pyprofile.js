'use strict';
// Offline parser and auditor for Python cProfile/pstats (.pstats, .prof), py-spy (.pyspy) and tracemalloc (.pytrace).
// Pure JavaScript, zero network calls, zero subprocesses.

const LOCAL_PATH_RE = /(?:^|[\s"'=(])(\/Users\/[A-Za-z0-9._-]+\/|\/home\/[A-Za-z0-9._-]+\/|[A-Za-z]:\\Users\\[A-Za-z0-9._-]+\\)/;
const SECRET_RE = /(?:token|api[_-]?key|password|passwd|secret|authorization|bearer)[=:\s"']+([A-Za-z0-9._~+/=-]{8,})|\bsk-[A-Za-z0-9]{16,}\b/i;
const EVAL_EXEC_RE = /\b(eval|exec|compile|pickle\.loads|_pickle\.loads|marshal\.loads)\b/;
const WAIT_LOCK_RE = /(?:threading\.|lock\.acquire|_thread\.lock|time\.sleep|select\.poll|epoll|kqueue|socket\.recv|ssl\.read|Condition\.wait)/i;

function fmtSeconds(sec) {
  if (!Number.isFinite(sec)) return '0 ms';
  if (sec >= 1) return `${sec.toFixed(3)} s`;
  if (sec >= 0.001) return `${(sec * 1000).toFixed(2)} ms`;
  return `${Math.round(sec * 1e6)} us`;
}

function fmtBytes(bytes) {
  if (!Number.isFinite(bytes)) return '0 B';
  if (bytes >= 1048576) return `${(bytes / 1048576).toFixed(2)} MiB`;
  if (bytes >= 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
  return `${Math.round(bytes)} B`;
}

function parseSizeToBytes(numStr, unitStr) {
  const n = Number(numStr) || 0;
  const u = (unitStr || 'B').toLowerCase();
  if (u === 'gib' || u === 'gb') return n * 1024 * 1024 * 1024;
  if (u === 'mib' || u === 'mb') return n * 1024 * 1024;
  if (u === 'kib' || u === 'kb') return n * 1024;
  return n;
}

function csvCell(v) {
  const s = String(v == null ? '' : v);
  return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

function addFinding(findings, rowFindings, severity, rule, scope, message, line) {
  const f = { severity, rule, scope, message, line: line || 1 };
  findings.push(f);
  if (rowFindings) rowFindings.push(f);
}

function finalizeRow(index, base, rowFindings) {
  const errorCount = rowFindings.filter((f) => f.severity === 'error').length;
  const warningCount = rowFindings.filter((f) => f.severity === 'warning').length;
  const risk = errorCount > 0 ? 'error' : (warningCount > 0 ? 'warning' : 'ok');
  const security = errorCount > 0
    ? `${errorCount} error${errorCount > 1 ? 's' : ''}${warningCount ? `, ${warningCount} warn` : ''}`
    : (warningCount > 0 ? `${warningCount} warning${warningCount > 1 ? 's' : ''}` : 'Clean');
  return {
    index,
    ...base,
    risk,
    security,
    errorCount,
    warningCount,
    findings: rowFindings,
  };
}

function parseCProfileText(text) {
  const lines = text.split(/\r?\n/);
  let totalCalls = 0;
  let totalSeconds = 0;
  const headerRe = /(\d+)\s+function calls(?:\s+\((\d+)\s+primitive calls\))?\s+in\s+([\d.]+)\s+seconds/i;
  for (const l of lines.slice(0, 15)) {
    const m = headerRe.exec(l);
    if (m) {
      totalCalls = Number(m[1]) || 0;
      totalSeconds = Number(m[3]) || 0;
      break;
    }
  }

  const rowRe = /^\s*(\d+(?:\/\d+)?)\s+([\d.]+)\s+([\d.]+)\s+([\d.]+)\s+([\d.]+)\s+(.+)$/;
  const rawEntries = [];
  for (let i = 0; i < lines.length; i += 1) {
    const m = rowRe.exec(lines[i]);
    if (!m) continue;
    const ncallsRaw = m[1];
    const parts = ncallsRaw.split('/');
    const totalNcalls = Number(parts[0]) || 0;
    const primCalls = parts.length > 1 ? (Number(parts[1]) || totalNcalls) : totalNcalls;
    const tottime = Number(m[2]) || 0;
    const percallTot = Number(m[3]) || 0;
    const cumtime = Number(m[4]) || 0;
    const percallCum = Number(m[5]) || 0;
    const loc = m[6].trim();
    const fnMatch = /^(.+?):(\d+)\((.*)\)$/.exec(loc);
    let file = loc;
    let fnLine = 0;
    let fnName = loc;
    if (fnMatch) {
      file = fnMatch[1];
      fnLine = Number(fnMatch[2]) || 0;
      fnName = fnMatch[3] || '<module>';
    } else if (/^\{(.+)\}$/.test(loc)) {
      file = '<builtin>';
      fnName = loc.slice(1, -1);
    }
    rawEntries.push({
      line: i + 1,
      ncallsRaw,
      totalNcalls,
      primCalls,
      tottime,
      percallTot,
      cumtime,
      percallCum,
      file,
      fnLine,
      fnName,
      raw: lines[i].trim(),
    });
  }

  if (!totalSeconds && rawEntries.length) {
    totalSeconds = rawEntries.reduce((acc, e) => acc + e.tottime, 0);
  }
  if (!totalCalls && rawEntries.length) {
    totalCalls = rawEntries.reduce((acc, e) => acc + e.totalNcalls, 0);
  }

  const rows = [];
  const findings = [];
  rawEntries.sort((a, b) => b.tottime - a.tottime || b.cumtime - a.cumtime);

  rawEntries.forEach((e, idx) => {
    const rf = [];
    const pct = totalSeconds > 0 ? (e.tottime / totalSeconds) * 100 : 0;
    const isWait = WAIT_LOCK_RE.test(e.fnName) || WAIT_LOCK_RE.test(e.file);
    const kind = isWait || e.file === '<builtin>' ? 'runtime' : 'hotspot';

    if (pct >= 25 || e.tottime >= 0.5) {
      addFinding(findings, rf, 'error', 'pyprof-blocking-hotspot', e.fnName,
        `${e.fnName} consumes ${fmtSeconds(e.tottime)} self time (${pct.toFixed(1)}% of total CPU).`, e.line);
    }
    if (e.totalNcalls >= 100000 || (e.primCalls > 0 && e.totalNcalls / e.primCalls >= 5)) {
      addFinding(findings, rf, 'warning', 'pyprof-call-storm', e.fnName,
        `${e.fnName} has ${e.ncallsRaw} calls (call storm or deep recursion).`, e.line);
    }
    if (EVAL_EXEC_RE.test(e.fnName) || EVAL_EXEC_RE.test(e.raw)) {
      addFinding(findings, rf, 'error', 'pyprof-eval-exec-hotspot', e.fnName,
        `Dynamic code or unsafe deserialization frame (${e.fnName}) appears in hot profile.`, e.line);
    }
    if (isWait && (e.tottime >= 0.05 || pct >= 10)) {
      addFinding(findings, rf, 'warning', 'pyprof-gil-lock-contention', e.fnName,
        `Blocking wait or lock contention in ${e.fnName} (${fmtSeconds(e.tottime)}).`, e.line);
    }
    if (LOCAL_PATH_RE.test(e.file)) {
      addFinding(findings, rf, 'warning', 'pyprof-local-path-leak', e.file,
        `Local home directory path leaked in profile filename: ${e.file}`, e.line);
    }
    if (SECRET_RE.test(e.raw)) {
      addFinding(findings, rf, 'error', 'pyprof-secret-in-frame', e.fnName,
        `Possible credential or API token exposed in profile entry.`, e.line);
    }

    rows.push(finalizeRow(idx, {
      line: e.line,
      name: e.fnName,
      scope: e.fnLine ? `${e.file}:${e.fnLine}` : e.file,
      kind,
      badge: `${pct.toFixed(1)}%`,
      value: `${fmtSeconds(e.tottime)} self · ${fmtSeconds(e.cumtime)} cum (${e.ncallsRaw} calls)`,
      raw: e.raw,
      attrs: {
        'Function': e.fnName,
        'File': e.fnLine ? `${e.file}:${e.fnLine}` : e.file,
        'Calls (total/prim)': e.ncallsRaw,
        'Self Time (tottime)': `${fmtSeconds(e.tottime)} (${pct.toFixed(1)}%)`,
        'Cumulative Time (cumtime)': fmtSeconds(e.cumtime),
        'Per-Call Self': fmtSeconds(e.percallTot),
        'Per-Call Cum': fmtSeconds(e.percallCum),
      },
    }, rf));
  });

  return {
    meta: {
      format: 'Python cProfile / pstats',
      duration: `${fmtSeconds(totalSeconds)} · ${totalCalls.toLocaleString()} calls`,
      totalSeconds,
      totalCalls,
    },
    totalLines: lines.length,
    rows,
    findings,
  };
}

function parseTracemalloc(text) {
  const lines = text.split(/\r?\n/);
  const rows = [];
  const findings = [];
  const lineRe = /^(.+?):(\d+):\s*size=([\d.]+)\s*(B|KiB|MiB|GiB|KB|MB|GB)(?:[^,]*),\s*count=(\d+)(?:[^,]*)(?:,\s*average=([\d.]+)\s*(B|KiB|MiB|GiB|KB|MB|GB))?/i;
  let totalBytes = 0;
  const entries = [];

  for (let i = 0; i < lines.length; i += 1) {
    const l = lines[i].trim();
    const m = lineRe.exec(l);
    if (!m) continue;
    const bytes = parseSizeToBytes(m[3], m[4]);
    const count = Number(m[5]) || 0;
    totalBytes += bytes;
    entries.push({
      line: i + 1,
      file: m[1].trim(),
      srcLine: Number(m[2]) || 0,
      bytes,
      count,
      avg: m[6] ? `${m[6]} ${m[7]}` : fmtBytes(count ? bytes / count : 0),
      raw: l,
    });
  }

  entries.sort((a, b) => b.bytes - a.bytes);
  entries.forEach((e, idx) => {
    const rf = [];
    const pct = totalBytes > 0 ? (e.bytes / totalBytes) * 100 : 0;
    const fnName = `${e.file.split(/[\\/]/).pop()}:${e.srcLine}`;
    if (e.bytes >= 10 * 1024 * 1024 || e.count >= 100000) {
      addFinding(findings, rf, 'error', 'pyprof-large-allocation', fnName,
        `Large memory retention of ${fmtBytes(e.bytes)} across ${e.count.toLocaleString()} blocks.`, e.line);
    }
    if (LOCAL_PATH_RE.test(e.file)) {
      addFinding(findings, rf, 'warning', 'pyprof-local-path-leak', e.file,
        `Local home directory path leaked in tracemalloc snapshot: ${e.file}`, e.line);
    }
    if (SECRET_RE.test(e.raw)) {
      addFinding(findings, rf, 'error', 'pyprof-secret-in-frame', fnName,
        `Possible secret or token string embedded in trace line.`, e.line);
    }

    rows.push(finalizeRow(idx, {
      line: e.line,
      name: fnName,
      scope: e.file,
      kind: 'hotspot',
      badge: `${pct.toFixed(1)}%`,
      value: `${fmtBytes(e.bytes)} (${e.count.toLocaleString()} blocks)`,
      raw: e.raw,
      attrs: {
        'Allocation Site': fnName,
        'File': e.file,
        'Retained Size': `${fmtBytes(e.bytes)} (${pct.toFixed(1)}%)`,
        'Object Count': e.count.toLocaleString(),
        'Average Block': e.avg,
      },
    }, rf));
  });

  return {
    meta: {
      format: 'Python tracemalloc Snapshot',
      duration: `${fmtBytes(totalBytes)} total`,
      totalBytes,
    },
    totalLines: lines.length,
    rows,
    findings,
  };
}

function parsePySpyFolded(text) {
  const lines = text.split(/\r?\n/);
  const byLeaf = new Map();
  let totalSamples = 0;

  for (let i = 0; i < lines.length; i += 1) {
    const l = lines[i].trim();
    if (!l || l.startsWith('#')) continue;
    const m = /^(.+?)\s+(\d+)$/.exec(l);
    if (!m) continue;
    const stack = m[1];
    const samples = Number(m[2]) || 0;
    totalSamples += samples;
    const frames = stack.split(';');
    const leaf = frames[frames.length - 1] || stack;
    const prev = byLeaf.get(leaf) || { leaf, samples: 0, stacks: 0, line: i + 1, raw: l };
    prev.samples += samples;
    prev.stacks += 1;
    byLeaf.set(leaf, prev);
  }

  const entries = Array.from(byLeaf.values()).sort((a, b) => b.samples - a.samples);
  const rows = [];
  const findings = [];
  entries.forEach((e, idx) => {
    const rf = [];
    const pct = totalSamples > 0 ? (e.samples / totalSamples) * 100 : 0;
    const isWait = WAIT_LOCK_RE.test(e.leaf);
    if (pct >= 25) {
      addFinding(findings, rf, 'error', 'pyprof-blocking-hotspot', e.leaf,
        `${e.leaf} accounts for ${pct.toFixed(1)}% of py-spy samples (${e.samples} samples).`, e.line);
    }
    if (EVAL_EXEC_RE.test(e.leaf)) {
      addFinding(findings, rf, 'error', 'pyprof-eval-exec-hotspot', e.leaf,
        `Dynamic eval/exec/pickle frame sampled in py-spy stack: ${e.leaf}`, e.line);
    }
    if (isWait && pct >= 10) {
      addFinding(findings, rf, 'warning', 'pyprof-gil-lock-contention', e.leaf,
        `Wait or lock frame ${e.leaf} accounts for ${pct.toFixed(1)}% of samples.`, e.line);
    }
    if (LOCAL_PATH_RE.test(e.raw)) {
      addFinding(findings, rf, 'warning', 'pyprof-local-path-leak', e.leaf,
        `Local home directory path exposed in py-spy stack.`, e.line);
    }
    if (SECRET_RE.test(e.raw)) {
      addFinding(findings, rf, 'error', 'pyprof-secret-in-frame', e.leaf,
        `Possible secret or token exposed in py-spy stack.`, e.line);
    }
    rows.push(finalizeRow(idx, {
      line: e.line,
      name: e.leaf,
      scope: `${e.stacks} stack${e.stacks > 1 ? 's' : ''}`,
      kind: isWait ? 'runtime' : 'hotspot',
      badge: `${pct.toFixed(1)}%`,
      value: `${e.samples.toLocaleString()} samples (${pct.toFixed(1)}%)`,
      raw: e.raw,
      attrs: {
        'Leaf Frame': e.leaf,
        'Samples': `${e.samples.toLocaleString()} (${pct.toFixed(1)}%)`,
        'Unique Stacks': String(e.stacks),
      },
    }, rf));
  });

  return {
    meta: {
      format: 'py-spy Folded Stacks',
      duration: `${totalSamples.toLocaleString()} samples`,
      totalSamples,
    },
    totalLines: lines.length,
    rows,
    findings,
  };
}

function parseSpeedscopeJson(obj, rawText) {
  const frames = (obj.shared && Array.isArray(obj.shared.frames)) ? obj.shared.frames : [];
  const profile = Array.isArray(obj.profiles) ? obj.profiles[0] : null;
  const counts = new Map();
  let totalWeight = 0;

  if (profile && Array.isArray(profile.samples) && Array.isArray(profile.weights)) {
    for (let i = 0; i < profile.samples.length; i += 1) {
      const stack = profile.samples[i];
      const w = Number(profile.weights[i]) || 1;
      totalWeight += w;
      const leafId = Array.isArray(stack) && stack.length ? stack[stack.length - 1] : 0;
      counts.set(leafId, (counts.get(leafId) || 0) + w);
    }
  } else {
    frames.forEach((f, i) => counts.set(i, 1));
    totalWeight = frames.length || 1;
  }

  const rows = [];
  const findings = [];
  const sorted = Array.from(counts.entries()).sort((a, b) => b[1] - a[1]);
  sorted.forEach(([fid, weight], idx) => {
    const f = frames[fid] || { name: `frame#${fid}`, file: '<unknown>', line: 0 };
    const name = f.name || `frame#${fid}`;
    const file = f.file || '<unknown>';
    const pct = totalWeight > 0 ? (weight / totalWeight) * 100 : 0;
    const isWait = WAIT_LOCK_RE.test(name);
    const rf = [];
    if (pct >= 25) {
      addFinding(findings, rf, 'error', 'pyprof-blocking-hotspot', name,
        `${name} accounts for ${pct.toFixed(1)}% of Speedscope weight.`, f.line || 1);
    }
    if (LOCAL_PATH_RE.test(file)) {
      addFinding(findings, rf, 'warning', 'pyprof-local-path-leak', file,
        `Local home path leaked in Speedscope frame: ${file}`, f.line || 1);
    }
    if (SECRET_RE.test(file) || SECRET_RE.test(name)) {
      addFinding(findings, rf, 'error', 'pyprof-secret-in-frame', name,
        `Possible secret or token in Speedscope frame metadata.`, f.line || 1);
    }
    rows.push(finalizeRow(idx, {
      line: f.line || idx + 1,
      name,
      scope: f.line ? `${file}:${f.line}` : file,
      kind: isWait ? 'runtime' : 'hotspot',
      badge: `${pct.toFixed(1)}%`,
      value: `${weight.toLocaleString()} weight (${pct.toFixed(1)}%)`,
      raw: JSON.stringify(f),
      attrs: {
        'Frame': name,
        'File': file,
        'Line': String(f.line || 0),
        'Weight': `${weight.toLocaleString()} (${pct.toFixed(1)}%)`,
      },
    }, rf));
  });

  return {
    meta: {
      format: 'py-spy Speedscope JSON',
      duration: `${totalWeight.toLocaleString()} ${profile && profile.unit ? profile.unit : 'samples'}`,
    },
    totalLines: rawText.split(/\r?\n/).length,
    rows,
    findings,
  };
}

function parseBinaryMarshalPstats(buf) {
  const strings = [];
  let cur = '';
  for (let i = 0; i < buf.length && strings.length < 400; i += 1) {
    const b = buf[i];
    if (b >= 32 && b <= 126) {
      cur += String.fromCharCode(b);
    } else {
      if (cur.length >= 4) strings.push(cur);
      cur = '';
    }
  }
  if (cur.length >= 4) strings.push(cur);

  const unique = Array.from(new Set(strings)).slice(0, 120);
  const rows = [];
  const findings = [];
  unique.forEach((s, idx) => {
    const rf = [];
    const isPath = /\.py$/i.test(s) || s.includes('/') || s.includes('\\');
    if (LOCAL_PATH_RE.test(s)) {
      addFinding(findings, rf, 'warning', 'pyprof-local-path-leak', s,
        `Local home directory path embedded in binary pstats symbol table: ${s}`, idx + 1);
    }
    if (EVAL_EXEC_RE.test(s)) {
      addFinding(findings, rf, 'error', 'pyprof-eval-exec-hotspot', s,
        `Dynamic eval/exec/pickle symbol present in binary pstats capture.`, idx + 1);
    }
    if (SECRET_RE.test(s)) {
      addFinding(findings, rf, 'error', 'pyprof-secret-in-frame', s,
        `Possible secret or token string found in binary pstats metadata.`, idx + 1);
    }
    rows.push(finalizeRow(idx, {
      line: idx + 1,
      name: s,
      scope: isPath ? 'module-path' : 'symbol',
      kind: isPath ? 'hotspot' : 'runtime',
      badge: 'marshal',
      value: isPath ? 'Python source path' : 'Extracted symbol',
      raw: s,
      attrs: {
        'Symbol': s,
        'Category': isPath ? 'Python source path' : 'Marshal symbol',
        'Container': 'CPython binary marshal pstats (parsed safely without executing marshal.loads)',
      },
    }, rf));
  });

  return {
    meta: {
      format: 'Python Binary pstats (Safe Static Inspection)',
      duration: `${fmtBytes(buf.length)} · ${rows.length} symbols`,
    },
    totalLines: rows.length,
    rows,
    findings,
  };
}

function parsePyProfile(input, fileName = 'profile.pstats') {
  const buf = Buffer.isBuffer(input) ? input : Buffer.from(String(input || ''), 'utf8');
  if (!buf.length) throw new Error('Profile file is empty.');

  // Detect binary CPython marshal pstats (starts with 0x7b '{' or 0xfb or contains NUL bytes)
  const sampleSlice = buf.subarray(0, Math.min(buf.length, 512));
  let nulCount = 0;
  for (let i = 0; i < sampleSlice.length; i += 1) {
    if (sampleSlice[i] === 0) nulCount += 1;
  }

  let res;
  if (nulCount > 4) {
    res = parseBinaryMarshalPstats(buf);
  } else {
    const text = buf.toString('utf8');
    const trimmed = text.trim();
    if (trimmed.startsWith('{') && trimmed.includes('"profiles"')) {
      const obj = JSON.parse(trimmed);
      res = parseSpeedscopeJson(obj, text);
    } else if (/size=[\d.]+\s*(B|KiB|MiB|GiB|KB|MB|GB)/i.test(text)) {
      res = parseTracemalloc(text);
    } else if (/ncalls\s+tottime\s+percall\s+cumtime/i.test(text) || /^\s*\d+(?:\/\d+)?\s+[\d.]+\s+[\d.]+\s+[\d.]+\s+[\d.]+\s+/m.test(text)) {
      res = parseCProfileText(text);
    } else if (/^.+;.+?\s+\d+$/m.test(text)) {
      res = parsePySpyFolded(text);
    } else {
      throw new Error(`Unrecognized Python profile format in ${fileName}. Expected cProfile/pstats table, py-spy folded/Speedscope JSON, tracemalloc dump or binary .pstats.`);
    }
  }

  const hotspots = res.rows.filter((r) => r.kind === 'hotspot');
  const runtime = res.rows.filter((r) => r.kind === 'runtime');
  const findingErrors = res.findings.filter((f) => f.severity === 'error').length;
  const findingWarnings = res.findings.filter((f) => f.severity === 'warning').length;

  return {
    meta: res.meta,
    totalLines: res.totalLines,
    rows: res.rows,
    hotspots,
    runtime,
    findings: res.findings,
    stats: {
      rowCount: res.rows.length,
      hotspotCount: hotspots.length,
      runtimeCount: runtime.length,
      findingErrors,
      findingWarnings,
    },
  };
}

function buildAuditMarkdown(entries) {
  const lines = ['# Python Profile & Trace Audit Report', ''];
  for (const { fileName, parsed } of entries) {
    lines.push(`## ${fileName}`);
    lines.push(`- **Format:** ${parsed.meta.format}`);
    lines.push(`- **Summary:** ${parsed.meta.duration}`);
    lines.push(`- **Rows:** ${parsed.stats.rowCount} (Hotspots: ${parsed.stats.hotspotCount}, Runtime/Waits: ${parsed.stats.runtimeCount})`);
    lines.push(`- **Findings:** ${parsed.stats.findingErrors} errors, ${parsed.stats.findingWarnings} warnings`);
    lines.push('');
    if (parsed.findings.length) {
      lines.push('| Severity | Rule | Scope | Message | Line |');
      lines.push('| --- | --- | --- | --- | ---: |');
      for (const f of parsed.findings) {
        lines.push(`| ${f.severity.toUpperCase()} | \`${f.rule}\` | ${f.scope} | ${f.message} | ${f.line} |`);
      }
      lines.push('');
    }
  }
  return lines.join('\n');
}

function buildDiffMarkdown(leftName, left, rightName, right) {
  const lines = [
    '# Python Profile Diff',
    '',
    `- **Baseline:** ${leftName} (${left.meta.format}, ${left.meta.duration})`,
    `- **Target:** ${rightName} (${right.meta.format}, ${right.meta.duration})`,
    '',
    '| Metric | Baseline | Target |',
    '| --- | ---: | ---: |',
    `| Parsed rows | ${left.stats.rowCount} | ${right.stats.rowCount} |`,
    `| Hotspots | ${left.stats.hotspotCount} | ${right.stats.hotspotCount} |`,
    `| Runtime/Waits | ${left.stats.runtimeCount} | ${right.stats.runtimeCount} |`,
    `| Error findings | ${left.stats.findingErrors} | ${right.stats.findingErrors} |`,
    `| Warning findings | ${left.stats.findingWarnings} | ${right.stats.findingWarnings} |`,
    '',
  ];
  const leftKeys = new Set(left.rows.map((r) => `${r.name}::${r.scope}`));
  const rightKeys = new Set(right.rows.map((r) => `${r.name}::${r.scope}`));
  const added = right.rows.filter((r) => !leftKeys.has(`${r.name}::${r.scope}`)).slice(0, 20);
  const removed = left.rows.filter((r) => !rightKeys.has(`${r.name}::${r.scope}`)).slice(0, 20);
  lines.push(`## Added Frames (${added.length})`);
  for (const r of added) lines.push(`- \`${r.name}\` (${r.scope}) — ${r.value}`);
  lines.push('');
  lines.push(`## Removed Frames (${removed.length})`);
  for (const r of removed) lines.push(`- \`${r.name}\` (${r.scope}) — ${r.value}`);
  lines.push('');
  return lines.join('\n');
}

function buildInventoryMarkdown(parsed, fileName) {
  const lines = [
    `# Python Profile Inventory: ${fileName}`,
    '',
    `- **Format:** ${parsed.meta.format}`,
    `- **Summary:** ${parsed.meta.duration}`,
    '',
    '| Function / Site | Module / Scope | Share | Metric | Status | Line |',
    '| --- | --- | --- | --- | --- | ---: |',
  ];
  for (const r of parsed.rows) {
    lines.push(`| ${r.name} | ${r.scope} | ${r.badge} | ${r.value} | ${r.security} | ${r.line} |`);
  }
  lines.push('');
  return lines.join('\n');
}

function buildInventoryCsv(parsed) {
  const header = 'name,scope,kind,badge,value,security,risk,line';
  const body = parsed.rows.map((r) => [
    csvCell(r.name),
    csvCell(r.scope),
    csvCell(r.kind),
    csvCell(r.badge),
    csvCell(r.value),
    csvCell(r.security),
    csvCell(r.risk),
    csvCell(r.line),
  ].join(','));
  return [header, ...body].join('\n') + '\n';
}

module.exports = {
  parsePyProfile,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildInventoryMarkdown,
  buildInventoryCsv,
};
