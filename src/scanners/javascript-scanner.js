const fs = require('node:fs');
const path = require('node:path');

const SOURCE_EXTENSIONS = new Set(['.js', '.jsx', '.mjs', '.cjs', '.ts', '.tsx', '.mts', '.cts']);
const SKIP_DIRS = new Set(['node_modules', '.git', '.wrangler', 'dist', 'build', 'coverage', '.next', '.nuxt', '.cache', 'vendor']);

// Review signals, not proof of an exploitable data flow. Keep rules explicit so
// users can inspect each match; dependency advisories live in scan-deps.
const RULES = [
  {
    id: 'js-eval',
    pattern: /\beval\s*\(/,
    severity: 'high',
    description: 'Dynamic JavaScript evaluation',
    recommendation: 'Remove eval(), especially where input may come from a user or network response',
  },
  {
    id: 'js-function-constructor',
    pattern: /\bnew\s+Function\s*\(/,
    severity: 'high',
    description: 'Dynamic Function constructor',
    recommendation: 'Use an explicit function or a constrained parser instead of compiling strings as code',
  },
  {
    id: 'js-insecure-tls',
    pattern: /\brejectUnauthorized\s*:\s*false\b/,
    severity: 'high',
    description: 'TLS certificate verification disabled',
    recommendation: 'Enable certificate verification and configure a trusted CA instead',
  },
];

function maskLine(line) {
  let state = 'code';
  let result = '';
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    const next = line[i + 1];
    if (state === 'code') {
      if (ch === '/' && next === '/') { result += ' '.repeat(line.length - i); break; }
      if (ch === "'" || ch === '"') { state = ch; result += ' '; continue; }
      if (ch === '`') { state = '`'; result += '`'; continue; }
      result += ch;
    } else if (state === '`') {
      if (ch === '\\') { result += '  '; i++; continue; }
      if (ch === '`') { state = 'code'; result += '`'; continue; }
      if (ch === '$' && next === '{') { result += '${'; i++; continue; }
      result += ' ';
    } else {
      if (ch === '\\') { result += '  '; i++; continue; }
      if (ch === state) state = 'code';
      result += ' ';
    }
  }
  return result;
}

async function runJavaScriptScan(dir, config = {}) {
  const findings = [];
  const ignorePatterns = (config.ignorePatterns || []).map(pattern => new RegExp(pattern));

  function walk(current) {
    let entries;
    try { entries = fs.readdirSync(current, { withFileTypes: true }); } catch { return; }
    for (const entry of entries) {
      const full = path.join(current, entry.name);
      const relative = path.relative(dir, full);
      if (ignorePatterns.some(pattern => pattern.test(relative))) continue;
      if (entry.isDirectory()) {
        if (!SKIP_DIRS.has(entry.name)) walk(full);
        continue;
      }
      if (!entry.isFile() || !SOURCE_EXTENSIONS.has(path.extname(entry.name).toLowerCase()) || /(?:\.d\.ts|\.min\.js)$/i.test(entry.name)) continue;
      let content;
      try {
        if (fs.statSync(full).size > 2 * 1024 * 1024) continue;
        content = fs.readFileSync(full, 'utf8');
      } catch { continue; }
      const lines = content.split(/\r?\n/);
      const usesChildProcess = /(?:require\s*\(\s*['"](?:node:)?child_process['"]\s*\)|from\s+['"](?:node:)?child_process['"])/.test(content);
      lines.forEach((line, index) => {
        const masked = maskLine(line);
        const trimmed = masked.trim();
        if (!trimmed || trimmed.startsWith('*') || trimmed.startsWith('/*')) return;
        if (usesChildProcess && /\bexec(?:Sync)?\s*\(\s*`[^`]*\$\{/.test(masked)) {
          findings.push({
            type: 'js-shell-command-template', severity: 'high', file: relative, line: index + 1,
            description: 'Shell command assembled from a template literal',
            recommendation: 'Use execFile or spawn with a fixed executable and separate argument array; validate untrusted input',
          });
        }
        for (const rule of RULES) {
          if (!rule.pattern.test(masked)) continue;
          findings.push({
            type: rule.id,
            severity: rule.severity,
            file: relative,
            line: index + 1,
            description: rule.description,
            recommendation: rule.recommendation,
          });
        }
      });
    }
  }

  walk(dir);
  return findings;
}

module.exports = { runJavaScriptScan };
