#!/usr/bin/env node
// spec-delta-scanner.mjs — Deterministic Spec-to-Code Delta Pre-Scanner
// Measures mechanical drift between docs/specs/*.md (+ AGENTS.md) and live code/tests
// across primary + sibling repositories in <2s with zero external dependencies.
//
// Usage (read-only default):
//   node .agents/skills/spec-delta/scripts/spec-delta-scanner.mjs [rootDir] [--with-siblings] [--days 30] [--pretty]
//
// Lock baseline after user approves spec/code alignment:
//   node .agents/skills/spec-delta/scripts/spec-delta-scanner.mjs [rootDir] [--with-siblings] --record-baseline

import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';

const SKIP_DIRS = new Set([
  '.git',
  '.state',
  '.tools',
  'node_modules',
  'vendor',
  'dist',
  'build',
  'ui_dist',
  'target',
  'scratch',
  'testdata',
  'videos',
  'out',
]);

const CODE_EXTS = new Set(['.go', '.ts', '.tsx', '.js', '.mjs', '.py', '.rs']);

const DEFAULT_BANNED_OFF_THESIS_PKGS = [
  'internal/vault',
  'internal/spendpolicy',
  'internal/capmanifest',
  'internal/automaton',
];

function parseArgs(argv) {
  const opts = {
    rootDir: process.cwd(),
    withSiblings: false,
    days: 30,
    pretty: false,
    recordBaseline: false,
  };
  const positional = [];
  for (let i = 2; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--with-siblings') opts.withSiblings = true;
    else if (a === '--pretty') opts.pretty = true;
    else if (a === '--record-baseline') opts.recordBaseline = true;
    else if (a === '--days' && argv[i + 1]) opts.days = Number(argv[++i]) || 30;
    else if (!a.startsWith('-')) positional.push(a);
  }
  if (positional.length > 0) opts.rootDir = path.resolve(positional[0]);
  return opts;
}

function toPosix(p) {
  return p.split(path.sep).join('/');
}

function runGit(cwd, args) {
  try {
    return execFileSync('git', args, {
      cwd,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
      maxBuffer: 16 * 1024 * 1024,
    }).trim();
  } catch {
    return '';
  }
}

function expandBraces(pattern) {
  const m = pattern.match(/^(.*?)\{([^{}]+)\}(.*)$/);
  if (!m) return [pattern];
  const [, pre, inner, post] = m;
  const parts = inner.split(',').map((s) => s.trim()).filter(Boolean);
  const out = [];
  for (const part of parts) {
    for (const expanded of expandBraces(`${pre}${part}${post}`)) {
      out.push(expanded);
    }
  }
  return out;
}

const SIBLING_REPOS = [
  'nektar',
  'nektar-core',
  'nektar-memory',
  'nektar-hermes',
  'nektar-obsidian',
];

function discoverRepos(rootDir, withSiblings) {
  const repos = [];
  const mainName = path.basename(rootDir);
  repos.push({ name: mainName, dir: rootDir, isPrimary: true });
  if (withSiblings) {
    const parent = path.dirname(rootDir);
    for (const sib of SIBLING_REPOS) {
      if (sib === mainName) continue;
      const sibDir = path.join(parent, sib);
      if (
        fs.existsSync(path.join(sibDir, '.git')) ||
        fs.existsSync(path.join(sibDir, 'go.mod')) ||
        fs.existsSync(path.join(sibDir, 'package.json')) ||
        fs.existsSync(path.join(sibDir, 'plugin.yaml'))
      ) {
        repos.push({ name: sib, dir: sibDir, isPrimary: false });
      }
    }
  }
  return repos;
}

function indexRepoFiles(repo) {
  const files = [];
  function walk(absDir, relPrefix) {
    let entries;
    try {
      entries = fs.readdirSync(absDir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const ent of entries) {
      if (SKIP_DIRS.has(ent.name)) continue;
      const absPath = path.join(absDir, ent.name);
      const relPath = relPrefix ? `${relPrefix}/${ent.name}` : ent.name;
      if (ent.isDirectory()) {
        walk(absPath, relPath);
      } else if (ent.isFile()) {
        files.push({
          repo: repo.name,
          repoDir: repo.dir,
          relPath,
          fullKey: `${repo.name}/${relPath}`,
          basename: ent.name,
          absPath,
          ext: path.extname(ent.name).toLowerCase(),
        });
      }
    }
  }
  walk(repo.dir, '');
  return files;
}

function countNonEmptyLines(text) {
  if (!text) return 0;
  let n = 0;
  for (const line of text.split(/\r?\n/)) {
    if (line.trim().length > 0) n++;
  }
  return n;
}

function parseFrontmatter(mdText) {
  const fm = {};
  const m = mdText.match(/^---\r?\n([\s\S]*?)\r?\n---\r?\n/);
  if (!m) return { frontmatter: fm, body: mdText, bodyStartLine: 1 };
  const raw = m[1];
  for (const line of raw.split(/\r?\n/)) {
    const idx = line.indexOf(':');
    if (idx > 0) {
      const k = line.slice(0, idx).trim();
      const v = line.slice(idx + 1).trim();
      fm[k] = v;
    }
  }
  const fmLines = m[0].split(/\r?\n/).length - 1;
  return { frontmatter: fm, body: mdText.slice(m[0].length), bodyStartLine: fmLines + 1 };
}

function resolveSubsystemTargets(subsystemRaw, primaryRepoName, allFiles) {
  if (!subsystemRaw || subsystemRaw === 'product-thesis') return [];
  const chunks = subsystemRaw.split('+').map((s) => s.trim()).filter(Boolean);
  const targets = [];
  for (const chunk of chunks) {
    for (const exp of expandBraces(chunk)) {
      const cleaned = exp.replace(/^\/+|\/+$/g, '');
      let repoName = primaryRepoName;
      let relPrefix = cleaned;
      const firstSlash = cleaned.indexOf('/');
      if (firstSlash > 0) {
        const maybeRepo = cleaned.slice(0, firstSlash);
        if (['nektar', 'nektar-core', 'nektar-memory', 'nektar-hermes', 'nektar-obsidian'].includes(maybeRepo)) {
          repoName = maybeRepo;
          relPrefix = cleaned.slice(firstSlash + 1);
        }
      }
      const matched = allFiles.filter(
        (f) =>
          f.repo === repoName &&
          (f.relPath === relPrefix ||
            f.relPath.startsWith(`${relPrefix}/`) ||
            f.relPath.startsWith(`${relPrefix}.`) ||
            f.relPath.startsWith(`${relPrefix}_`))
      );
      targets.push({ repo: repoName, pattern: relPrefix, matchedCount: matched.length, matched });
    }
  }
  return targets;
}

function parseLineNums(lineSpec) {
  if (!lineSpec) return [];
  const nums = [];
  for (const part of lineSpec.split(',')) {
    const trimmed = part.trim();
    const rangeMatch = trimmed.match(/^(\d+)(?:-(\d+))?$/);
    if (rangeMatch) {
      const start = Number(rangeMatch[1]);
      const end = rangeMatch[2] ? Number(rangeMatch[2]) : start;
      nums.push({ start, end });
    }
  }
  return nums;
}

function resolveCitedFile(rawPath, preferredFiles, allFiles, primaryRepoName) {
  const norm = rawPath.replace(/\\/g, '/').replace(/^\.\//, '');
  // 1. Exact repo-prefixed match (e.g. nektar-memory/internal/service/app.go)
  const exactFull = allFiles.find((f) => f.fullKey === norm);
  if (exactFull) return exactFull;

  // 2. Exact relPath in primary repo, then any repo
  const primaryRel = allFiles.find((f) => f.repo === primaryRepoName && f.relPath === norm);
  if (primaryRel) return primaryRel;
  const anyRel = allFiles.find((f) => f.relPath === norm);
  if (anyRel) return anyRel;

  // 3. Suffix match inside preferred subsystem files first
  const prefSuffix = preferredFiles.filter(
    (f) => f.relPath === norm || f.relPath.endsWith(`/${norm}`) || f.basename === norm
  );
  if (prefSuffix.length === 1) return prefSuffix[0];
  if (prefSuffix.length > 1) {
    const nonTest = prefSuffix.filter((f) => !f.basename.endsWith('_test.go'));
    if (nonTest.length >= 1) return nonTest[0];
    return prefSuffix[0];
  }

  // 4. Suffix or basename match across all repos (prefer primary repo)
  const allSuffix = allFiles.filter(
    (f) => f.relPath.endsWith(`/${norm}`) || f.basename === norm
  );
  if (allSuffix.length === 1) return allSuffix[0];
  if (allSuffix.length > 1) {
    const inPrimary = allSuffix.filter((f) => f.repo === primaryRepoName);
    if (inPrimary.length >= 1) return inPrimary[0];
    return allSuffix[0];
  }
  return null;
}

const IGNORE_IDENTIFIERS = new Set([
  'PROVEN',
  'DENIED',
  'UNPROVABLE',
  'FRESH',
  'DRIFTED',
  'STALE',
  'Public',
  'Working',
  'Locked',
  'True',
  'False',
  'true',
  'false',
  'nil',
  'err',
  'ctx',
  'HTTP',
  'JSON',
  'CBOR',
  'SQLite',
  'FTS5',
  'WASM',
  'BSV',
  'SPV',
  'HMAC',
  'ECDSA',
  'HKDF',
  'GGM',
  'SMT',
  'CLI',
  'MCP',
  'LLM',
]);

function extractCandidateSymbols(lineText) {
  const syms = [];
  const tickRe = /`([^`]+)`/g;
  let m;
  while ((m = tickRe.exec(lineText)) !== null) {
    const raw = m[1].trim();
    // Skip file:line tokens, paths, CLI commands, flags, markdown callouts
    if (/\.(go|md|html|txt|json|yml|yaml|wasm|zip|mg|ilang)\b/i.test(raw)) continue;
    if (raw.includes('/') || raw.includes('\\') || raw.includes(' ')) {
      // Check for Const = Value pattern like `MaxCallerQueryFacts = 32` or `PolicyRuleCount = 0`
      const eqMatch = raw.match(/^([A-Za-z_][A-Za-z0-9_.]*)\s*=\s*(.+)$/);
      if (eqMatch) {
        const ident = eqMatch[1].includes('.') ? eqMatch[1].split('.').pop() : eqMatch[1];
        syms.push({ symbol: ident, expectedValue: eqMatch[2].trim(), raw });
      }
      continue;
    }
    const clean = raw.replace(/\(\.\.\.\)$|\(\)$/, '');
    const methodParts = clean.split('.');
    const leaf = methodParts[methodParts.length - 1];
    if (/^[A-Za-z_][A-Za-z0-9_]{3,}$/.test(leaf) && !IGNORE_IDENTIFIERS.has(leaf)) {
      syms.push({ symbol: leaf, expectedValue: null, raw });
    }
  }
  return syms;
}

function findSymbolLines(lines, symbol) {
  const hits = [];
  const defHits = [];
  const escaped = symbol.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const wordRe = new RegExp(`\\b${escaped}\\b`);
  const defRe = new RegExp(`^\\s*(func\\s+(\\([^)]+\\)\\s*)?${escaped}\\b|type\\s+${escaped}\\b|(const|var)\\s+${escaped}\\b|${escaped}\\s*=)`);
  for (let i = 0; i < lines.length; i++) {
    if (wordRe.test(lines[i])) {
      hits.push(i + 1);
      if (defRe.test(lines[i])) defHits.push(i + 1);
    }
  }
  return { hits, defHits };
}

const RUNTIME_VAULT_FILES = new Set([
  'soul.md',
  'soul/soul.md',
  'MEMORY.md',
  'CLAUDE.md',
  'GEMINI.md',
]);

function extractPairedSymbolBeforeCite(line, citeStartIdx) {
  // Match pattern like: `FuncOrMethod` (`path/file.go:123`)
  const prefix = line.slice(Math.max(0, citeStartIdx - 110), citeStartIdx);
  const m = prefix.match(/`([A-Za-z_][A-Za-z0-9_.]*)`\s*\([^()]*$/);
  if (!m) return null;
  const parts = m[1].replace(/\(\.\.\.\)$|\(\)$/, '').split('.');
  const leaf = parts[parts.length - 1];
  if (/^[A-Za-z_][A-Za-z0-9_]{2,}$/.test(leaf) && !IGNORE_IDENTIFIERS.has(leaf)) {
    return leaf;
  }
  return null;
}

function auditSpecCitations(specPath, specRel, mdText, preferredFiles, allFiles, fileCache, primaryRepoName) {
  const lines = mdText.split(/\r?\n/);
  const citations = [];
  const fileCiteRe = /`((?:[A-Za-z0-9_.-]+\/)*[A-Za-z0-9_.-]+\.(?:go|ts|js|mjs|md|yml|yaml|html))(?::(\d+(?:-\d+)?(?:\s*,\s*\d+(?:-\d+)?)*))?`/g;

  for (let idx = 0; idx < lines.length; idx++) {
    const line = lines[idx];
    const specLine = idx + 1;
    let m;
    fileCiteRe.lastIndex = 0;
    const citedOnLine = [];
    while ((m = fileCiteRe.exec(line)) !== null) {
      citedOnLine.push({
        rawFile: m[1],
        rawLines: m[2] || null,
        pairedSymbol: extractPairedSymbolBeforeCite(line, m.index),
      });
    }
    if (citedOnLine.length === 0) continue;

    // Also extract explicit `Const = NumericValue` claims on the line
    const constEqClaims = extractCandidateSymbols(line).filter(
      (s) => s.expectedValue && /^\d+$/.test(s.expectedValue)
    );

    for (const cite of citedOnLine) {
      if (RUNTIME_VAULT_FILES.has(cite.rawFile) || cite.rawFile.startsWith('.')) continue;

      const target = resolveCitedFile(cite.rawFile, preferredFiles, allFiles, primaryRepoName);
      if (!target) {
        citations.push({
          spec: specRel,
          specLine,
          cited: cite.rawLines ? `${cite.rawFile}:${cite.rawLines}` : cite.rawFile,
          status: 'MISSING_FILE',
          resolvedFile: null,
        });
        continue;
      }

      if (!fileCache.has(target.absPath)) {
        fileCache.set(target.absPath, fs.readFileSync(target.absPath, 'utf8').split(/\r?\n/));
      }
      const targetLines = fileCache.get(target.absPath);
      const ranges = parseLineNums(cite.rawLines);

      let outOfRange = false;
      for (const r of ranges) {
        if (r.start > targetLines.length) {
          outOfRange = true;
          citations.push({
            spec: specRel,
            specLine,
            cited: `${cite.rawFile}:${r.start}`,
            status: 'LINE_OUT_OF_RANGE',
            resolvedFile: target.fullKey,
            fileTotalLines: targetLines.length,
          });
        }
      }
      if (outOfRange) continue;

      if (cite.pairedSymbol) {
        const { hits, defHits } = findSymbolLines(targetLines, cite.pairedSymbol);
        if (hits.length === 0) {
          let movedTo = null;
          const searchPool =
            preferredFiles.length > 0
              ? preferredFiles
              : allFiles.filter((f) => f.repo === target.repo && f.ext === '.go');
          for (const cand of searchPool) {
            if (cand.absPath === target.absPath || cand.ext !== '.go') continue;
            if (!fileCache.has(cand.absPath)) {
              try {
                fileCache.set(cand.absPath, fs.readFileSync(cand.absPath, 'utf8').split(/\r?\n/));
              } catch {
                continue;
              }
            }
            const candHits = findSymbolLines(fileCache.get(cand.absPath), cite.pairedSymbol);
            if (candHits.defHits.length > 0 || candHits.hits.length > 0) {
              const bestLine = candHits.defHits[0] || candHits.hits[0];
              movedTo = `${cand.fullKey}:${bestLine}`;
              break;
            }
          }
          citations.push({
            spec: specRel,
            specLine,
            cited: cite.rawLines ? `${cite.rawFile}:${cite.rawLines}` : cite.rawFile,
            symbol: cite.pairedSymbol,
            status: movedTo ? 'MOVED_SYMBOL' : 'SYMBOL_NOT_IN_CITED_FILE',
            resolvedFile: target.fullKey,
            movedTo,
          });
        } else if (ranges.length > 0) {
          let minDist = Infinity;
          let closestHit = hits[0];
          for (const h of hits) {
            for (const r of ranges) {
              const dist = h < r.start ? r.start - h : h > r.end ? h - r.end : 0;
              if (dist < minDist) {
                minDist = dist;
                closestHit = h;
              }
            }
          }
          citations.push({
            spec: specRel,
            specLine,
            cited: `${cite.rawFile}:${cite.rawLines}`,
            symbol: cite.pairedSymbol,
            status: minDist <= 25 ? 'EXACT' : 'LINE_DRIFT',
            resolvedFile: target.fullKey,
            actualLine: defHits[0] || closestHit,
            lineDelta: minDist,
          });
        } else {
          citations.push({
            spec: specRel,
            specLine,
            cited: cite.rawFile,
            symbol: cite.pairedSymbol,
            status: 'EXACT',
            resolvedFile: target.fullKey,
            actualLine: defHits[0] || hits[0],
            lineDelta: 0,
          });
        }
      } else {
        citations.push({
          spec: specRel,
          specLine,
          cited: cite.rawLines ? `${cite.rawFile}:${cite.rawLines}` : cite.rawFile,
          symbol: null,
          status: 'EXACT',
          resolvedFile: target.fullKey,
        });
      }

      for (const claim of constEqClaims) {
        const { hits, defHits } = findSymbolLines(targetLines, claim.symbol);
        if (hits.length > 0) {
          const checkLine = targetLines[(defHits[0] || hits[0]) - 1] || '';
          const numMatch = checkLine.match(/=\s*(\d+)\b/);
          if (numMatch && numMatch[1] !== claim.expectedValue) {
            citations.push({
              spec: specRel,
              specLine,
              cited: `${cite.rawFile} (${claim.raw})`,
              symbol: claim.symbol,
              status: 'VALUE_MISMATCH',
              resolvedFile: target.fullKey,
              expectedValue: claim.expectedValue,
              actualValue: numMatch[1],
            });
          }
        }
      }
    }
  }
  return citations;
}

function auditFrozenBoundaries(primaryRepo, allFiles, archTestTexts, days) {
  const results = [];
  const archCombined = archTestTexts.join('\n');

  for (const pkgRel of DEFAULT_BANNED_OFF_THESIS_PKGS) {
    const pkgFiles = allFiles.filter(
      (f) => f.repo === primaryRepo.name && f.relPath.startsWith(`${pkgRel}/`) && f.ext === '.go'
    );
    const prodFiles = pkgFiles.filter((f) => !f.basename.endsWith('_test.go'));
    let prodLoc = 0;
    let exportedCount = 0;
    for (const pf of prodFiles) {
      const txt = fs.readFileSync(pf.absPath, 'utf8');
      prodLoc += countNonEmptyLines(txt);
      const expMatches = txt.match(/^\s*(func|type|var|const)\s+[A-Z][A-Za-z0-9_]*/gm);
      exportedCount += expMatches ? expMatches.length : 0;
    }

    const dirtyRaw = runGit(primaryRepo.dir, ['status', '--porcelain', '--', pkgRel]);
    const recentCommitsRaw = runGit(primaryRepo.dir, [
      'log',
      `--since=${days}.days`,
      '--oneline',
      '--',
      pkgRel,
    ]);
    const recentCommits = recentCommitsRaw ? recentCommitsRaw.split(/\r?\n/).filter(Boolean) : [];

    // Check if arch_test.go mechanically bans reintroduction (TestArchNoOffThesisPackagesReintroduced) or freezes this package
    const baseName = path.basename(pkgRel);
    const freezeRe = new RegExp(`(NoOffThesis|OffThesis|Frozen|Freeze)[\\s\\S]{0,600}"${baseName}"`, 'i');
    const mechanicallyFrozenInArchTest = freezeRe.test(archCombined);

    let status;
    if (prodFiles.length > 0) {
      status = 'REINTRODUCED_OFF_THESIS_PKG';
    } else if (!mechanicallyFrozenInArchTest) {
      status = 'ABSENT_PROSE_ONLY';
    } else if (dirtyRaw.length > 0) {
      status = 'ABSENT_BANNED_WITH_LOCAL_DIFF';
    } else {
      status = 'ABSENT_BANNED_LOCKED';
    }

    results.push({
      package: `${primaryRepo.name}/${pkgRel}`,
      prodFiles: prodFiles.length,
      prodLoc,
      exportedSymbols: exportedCount,
      dirtyWorkingTree: dirtyRaw.length > 0,
      commitsLastNDays: recentCommits.length,
      mechanicallyFrozenInArchTest,
      status,
    });
  }
  return results;
}

function auditSurfaceTerminology(repos, allFiles) {
  const hits = [];
  const surfaceFiles = allFiles.filter((f) => {
    if (!['.md', '.html', '.txt', '.go', '.py', '.ts', '.mjs', '.yaml', '.json'].includes(f.ext)) return false;
    if (f.basename.endsWith('_test.go') || f.basename.startsWith('test_') || f.relPath.startsWith('tests/')) return false;
    if (f.relPath.startsWith('docs/specs/') || f.relPath.startsWith('docs/experimental/rfcs/')) return false;
    if (f.relPath.includes('/skills/spec-delta/')) return false;
    if (
      f.relPath === 'README.md' ||
      f.relPath === 'AGENTS.md' ||
      f.relPath === 'CATALOG.yaml' ||
      f.relPath === 'plugin.yaml' ||
      f.relPath === 'manifest.json' ||
      f.relPath === 'package.json' ||
      f.relPath === 'install.mjs' ||
      f.ext === '.py' ||
      f.relPath.startsWith('src/') ||
      f.relPath.startsWith('docs/') ||
      f.relPath.startsWith('site/') ||
      f.relPath.startsWith('skills/') ||
      f.relPath.startsWith('.agents/skills/') ||
      f.relPath.startsWith('cmd/') ||
      f.relPath.includes('internal/materialize/') ||
      f.relPath.includes('internal/mdsync/')
    ) {
      return true;
    }
    return false;
  });

  const checks = [
    {
      id: 'RAW_NUMERIC_ACCESS_ZONE',
      re: /\b(Level\s+(?:25|80)|L(?:25|80)\s+(?:memory|vault|secret|clearance|tier|note))\b/i,
      negationRe: /never|replac|instead of|ban|avoid/i,
    },
    {
      id: 'RETIRED_SITE_VERIFY_OR_HOSTED_LINK',
      re: /(?:https?:\/\/nektar\.run\/verify|site\/verify\/)/i,
      negationRe: /never|not\b|removed|forbid|ban|retired|deleted|do\s+\*\*not\*\*/i,
    },
    {
      id: 'OFF_THESIS_ROBOT_JUDGE_FRAMING',
      re: /\bRobot Judge\b/,
      negationRe: /never|retired|formerly|not\b|avoid|ban/i,
    },
    {
      id: 'RETIRED_OFF_THESIS_OR_ZIP_SALE',
      re: /\b(DisclosureSale|NektarAutomaton|NektarAgentVault|brc181_escalate|spend_vault|CompleteOrderAndUnlock)\b/,
      negationRe: /never|retired|removed|deleted|banned|no longer|forbid|not\b|avoid|git\s+grep/i,
    },
  ];

  for (const sf of surfaceFiles) {
    // Only scan prose/help/templates in .go files (cmd/, materialize, mdsync)
    let text;
    try {
      text = fs.readFileSync(sf.absPath, 'utf8');
    } catch {
      continue;
    }
    const lines = text.split(/\r?\n/);
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      for (const chk of checks) {
        if (chk.re.test(line) && !chk.negationRe.test(line)) {
          hits.push({
            rule: chk.id,
            file: sf.fullKey,
            line: i + 1,
            snippet: line.trim().slice(0, 140),
          });
        }
      }
    }
  }
  return hits;
}

function auditFitnessAndNegativeTests(repos, allFiles, specSummaries) {
  const archTests = [];
  const archTexts = [];
  for (const repo of repos) {
    const af = allFiles.find((f) => f.repo === repo.name && f.relPath === 'arch_test.go');
    if (!af) continue;
    const txt = fs.readFileSync(af.absPath, 'utf8');
    archTexts.push(txt);
    const fnRe = /^func\s+(Test[A-Za-z0-9_]+)\s*\(/gm;
    let m;
    const tests = [];
    while ((m = fnRe.exec(txt)) !== null) tests.push(m[1]);
    archTests.push({ repo: repo.name, file: af.fullKey, count: tests.length, tests });
  }

  const negNameRe = /(Reject|Deny|Denied|Fail|Forbid|Invalid|Tamper|Replay|Contradict|Monotonic|Poison|Bypass|Leak|Redac|Spoof|Revok|Circuit|Tripped|Expired|OutOfBounds)/i;

  const perSpecTestHealth = specSummaries
    .filter((s) => s.subsystemTargets.length > 0)
    .map((s) => {
      const dirs = new Set();
      for (const t of s.subsystemTargets) {
        for (const mf of t.matched) {
          dirs.add(`${mf.repo}:${path.posix.dirname(mf.relPath)}`);
        }
      }
      let totalTests = 0;
      let negativeTests = 0;
      for (const key of dirs) {
        const [repoName, dirRel] = key.split(':');
        const testFiles = allFiles.filter(
          (f) =>
            f.repo === repoName &&
            (dirRel === '.' ? !f.relPath.includes('/') : f.relPath.startsWith(`${dirRel}/`)) &&
            f.basename.endsWith('_test.go')
        );
        for (const tf of testFiles) {
          const txt = fs.readFileSync(tf.absPath, 'utf8');
          const fnRe = /^func\s+(Test[A-Za-z0-9_]+)\s*\(/gm;
          let m;
          while ((m = fnRe.exec(txt)) !== null) {
            totalTests++;
            if (negNameRe.test(m[1])) negativeTests++;
          }
        }
      }
      return {
        spec: s.spec,
        invariantsDeclared: s.invariantCount,
        totalTestsInSubsystem: totalTests,
        adversarialOrNegativeTests: negativeTests,
        negativeTestRatio: totalTests > 0 ? Number((negativeTests / totalTests).toFixed(2)) : 0,
      };
    });

  return { archTests, archTexts, perSpecTestHealth };
}

function main() {
  const opts = parseArgs(process.argv);
  const repos = discoverRepos(opts.rootDir, opts.withSiblings);
  const specHostRepo =
    repos.find((r) => fs.existsSync(path.join(r.dir, 'docs', 'specs'))) || repos[0];
  const primaryRepo = specHostRepo;
  const allFiles = repos.flatMap((r) => indexRepoFiles(r));
  const fileCache = new Map();

  const specDir = path.join(specHostRepo.dir, 'docs', 'specs');
  const specFiles = fs.existsSync(specDir)
    ? fs
        .readdirSync(specDir)
        .filter((n) => n.endsWith('.md'))
        .sort()
        .map((n) => path.join(specDir, n))
    : [];

  const allCitations = [];
  const specSummaries = [];

  for (const sp of specFiles) {
    const specRel = toPosix(path.relative(primaryRepo.dir, sp));
    const mdText = fs.readFileSync(sp, 'utf8');
    const { frontmatter } = parseFrontmatter(mdText);
    const subsystemTargets = resolveSubsystemTargets(
      frontmatter.subsystem || '',
      primaryRepo.name,
      allFiles
    );
    const preferredFiles = subsystemTargets.flatMap((t) => t.matched);
    const citations = auditSpecCitations(
      sp,
      specRel,
      mdText,
      preferredFiles,
      allFiles,
      fileCache,
      primaryRepo.name
    );
    allCitations.push(...citations);

    const invariantMatches = mdText.match(/^-\s+\*\*I\d+\s+[—–-]/gm);
    const citedFileKeys = new Set(citations.map((c) => c.resolvedFile).filter(Boolean));

    // Find uncited >=150 LOC production files inside mapped subsystem directories
    const uncitedProdFiles = [];
    const seenUncited = new Set();
    for (const mf of preferredFiles) {
      if (mf.ext !== '.go' || mf.basename.endsWith('_test.go')) continue;
      if (citedFileKeys.has(mf.fullKey) || seenUncited.has(mf.fullKey)) continue;
      seenUncited.add(mf.fullKey);
      const loc = countNonEmptyLines(fs.readFileSync(mf.absPath, 'utf8'));
      if (loc >= 150) {
        uncitedProdFiles.push({ file: mf.fullKey, prodLoc: loc });
      }
    }
    uncitedProdFiles.sort((a, b) => b.prodLoc - a.prodLoc);

    // Check dirty git status across subsystem targets
    const dirtySubsystemFiles = [];
    for (const repo of repos) {
      const repoMatched = preferredFiles.filter((f) => f.repo === repo.name);
      if (repoMatched.length === 0) continue;
      const dirtyOut = runGit(repo.dir, ['status', '--porcelain']);
      if (!dirtyOut) continue;
      const matchedSet = new Set(repoMatched.map((f) => f.relPath));
      for (const dLine of dirtyOut.split(/\r?\n/)) {
        if (!dLine.trim()) continue;
        const status = dLine.slice(0, 2).trim();
        const fileRel = dLine.slice(3).trim().replace(/\\/g, '/');
        if (matchedSet.has(fileRel)) {
          dirtySubsystemFiles.push({ file: `${repo.name}/${fileRel}`, gitStatus: status });
        }
      }
    }

    specSummaries.push({
      spec: specRel,
      subsystem: frontmatter.subsystem || 'global',
      status: frontmatter.status || 'unknown',
      updated: frontmatter.updated || null,
      invariantCount: invariantMatches ? invariantMatches.length : 0,
      subsystemTargets: subsystemTargets.map((t) => ({
        repo: t.repo,
        pattern: t.pattern,
        matchedFiles: t.matchedCount,
        matched: t.matched,
      })),
      citationsTotal: citations.length,
      citationsExact: citations.filter((c) => c.status === 'EXACT').length,
      citationsIssues: citations.filter((c) => c.status !== 'EXACT'),
      uncitedLargeSubsystemFiles: uncitedProdFiles.slice(0, 8),
      dirtySubsystemFiles,
    });
  }

  const fitness = auditFitnessAndNegativeTests(repos, allFiles, specSummaries);
  const frozenBoundaryDelta = auditFrozenBoundaries(
    primaryRepo,
    allFiles,
    fitness.archTexts,
    opts.days
  );
  const terminologyAndSurfaceDelta = auditSurfaceTerminology(repos, allFiles);

  // Baseline comparison if .agents/spec-baseline.json exists
  const baselinePath = path.join(primaryRepo.dir, '.agents', 'spec-baseline.json');
  let baselineDelta = null;
  if (fs.existsSync(baselinePath)) {
    try {
      const prev = JSON.parse(fs.readFileSync(baselinePath, 'utf8'));
      const frozenGrowth = [];
      for (const cur of frozenBoundaryDelta) {
        const old = (prev.frozenPackages || []).find((p) => p.package === cur.package);
        if (old && (cur.prodLoc > old.prodLoc || cur.exportedSymbols > old.exportedSymbols)) {
          frozenGrowth.push({
            package: cur.package,
            locDelta: cur.prodLoc - old.prodLoc,
            exportDelta: cur.exportedSymbols - old.exportedSymbols,
          });
        }
      }
      baselineDelta = { baselineRecordedAt: prev.recordedAt, frozenGrowth };
    } catch {
      baselineDelta = { error: 'Failed to parse .agents/spec-baseline.json' };
    }
  }

  if (opts.recordBaseline) {
    const snapshot = {
      recordedAt: new Date().toISOString(),
      repos: repos.map((r) => ({
        name: r.name,
        headSha: runGit(r.dir, ['rev-parse', 'HEAD']),
      })),
      specs: specSummaries.map((s) => ({
        spec: s.spec,
        updated: s.updated,
        citationsTotal: s.citationsTotal,
        citationsExact: s.citationsExact,
      })),
      frozenPackages: frozenBoundaryDelta.map((f) => ({
        package: f.package,
        prodFiles: f.prodFiles,
        prodLoc: f.prodLoc,
        exportedSymbols: f.exportedSymbols,
      })),
    };
    fs.mkdirSync(path.dirname(baselinePath), { recursive: true });
    fs.writeFileSync(baselinePath, `${JSON.stringify(snapshot, null, 2)}\n`, 'utf8');
  }

  // Compute transparent 0-100 Spec Alignment Score
  const totalCites = allCitations.length || 1;
  const exactCites = allCitations.filter((c) => c.status === 'EXACT').length;
  const brokenCites = allCitations.filter((c) =>
    ['MISSING_FILE', 'SYMBOL_NOT_IN_CITED_FILE', 'MOVED_SYMBOL', 'VALUE_MISMATCH', 'LINE_OUT_OF_RANGE'].includes(
      c.status
    )
  ).length;
  const driftedLines = allCitations.filter((c) => c.status === 'LINE_DRIFT').length;

  const citationScore = Math.max(
    0,
    Math.round(30 * (1 - (brokenCites * 1.0 + driftedLines * 0.35) / totalCites))
  );
  const frozenReintroduced = frozenBoundaryDelta.filter((f) => f.status === 'REINTRODUCED_OFF_THESIS_PKG').length;
  const frozenUnratcheted = frozenBoundaryDelta.filter((f) => !f.mechanicallyFrozenInArchTest).length;
  const frozenDirtyUnratcheted = frozenBoundaryDelta.filter((f) => f.dirtyWorkingTree && !f.mechanicallyFrozenInArchTest).length;
  const boundaryScore = Math.max(0, 20 - frozenReintroduced * 8 - frozenUnratcheted * 4 - frozenDirtyUnratcheted * 3);
  const surfaceScore = Math.max(0, 20 - terminologyAndSurfaceDelta.length * 3);
  const weakNegSpecs = fitness.perSpecTestHealth.filter((p) => p.adversarialOrNegativeTests < p.invariantsDeclared).length;
  const fitnessScore = Math.max(0, 30 - weakNegSpecs * 6);
  const totalScore = citationScore + boundaryScore + surfaceScore + fitnessScore;

  const report = {
    scannedAt: new Date().toISOString(),
    repos: repos.map((r) => ({
      name: r.name,
      dir: toPosix(r.dir),
      headSha: runGit(r.dir, ['rev-parse', '--short', 'HEAD']),
    })),
    alignmentScore: {
      total: totalScore,
      max: 100,
      breakdown: {
        citationFidelity: `${citationScore}/30`,
        frozenBoundaryDiscipline: `${boundaryScore}/20`,
        surfaceAndTerminologyAlignment: `${surfaceScore}/20`,
        fitnessAndAdversarialTestCoverage: `${fitnessScore}/30`,
      },
      note: 'Mechanical pre-scan score (max 100) checks citations, terminology, and banned-directory absence ONLY — NOT semantic compliance. Always run Phase 2 entrypoint, default-wiring, and adversarial mutation checks.',
    },
    citationSummary: {
      total: allCitations.length,
      exact: exactCites,
      lineDrift: driftedLines,
      brokenOrMoved: brokenCites,
      issues: allCitations.filter((c) => c.status !== 'EXACT'),
    },
    specs: specSummaries.map((s) => ({
      spec: s.spec,
      subsystem: s.subsystem,
      status: s.status,
      updated: s.updated,
      invariantCount: s.invariantCount,
      subsystemTargets: s.subsystemTargets.map(({ repo, pattern, matchedFiles }) => ({
        repo,
        pattern,
        matchedFiles,
      })),
      citationsTotal: s.citationsTotal,
      citationsExact: s.citationsExact,
      citationsIssuesCount: s.citationsIssues.length,
      uncitedLargeSubsystemFiles: s.uncitedLargeSubsystemFiles,
      dirtySubsystemFiles: s.dirtySubsystemFiles,
    })),
    frozenBoundaryDelta,
    terminologyAndSurfaceDelta,
    fitnessGateDelta: {
      archTests: fitness.archTests.map(({ repo, file, count }) => ({ repo, file, count })),
      perSpecTestHealth: fitness.perSpecTestHealth,
    },
    baselineDelta,
    baselineRecorded: opts.recordBaseline ? toPosix(baselinePath) : null,
  };

  process.stdout.write(`${JSON.stringify(report, null, opts.pretty ? 2 : 0)}\n`);
}

main();
