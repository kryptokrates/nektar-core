#!/usr/bin/env node
// spec-delta-scanner.mjs — Deterministic Spec-to-Code Delta Pre-Scanner
// Verifies exported Chokepoint packages/symbols, Test* anchors, frozen off-thesis boundaries,
// surface/cross-doc terminology alignment, and fitness test ratios across primary + sibling repos in <2s.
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
  '.git', '.state', '.tools', 'node_modules', 'vendor', 'dist', 'build',
  'ui_dist', 'target', 'scratch', 'testdata', 'videos', 'out',
]);

const CODE_EXTS = new Set(['.go', '.ts', '.tsx', '.js', '.mjs', '.py', '.rs']);
const DEFAULT_BANNED_OFF_THESIS_PKGS = [
  'internal/vault',
  'internal/spendpolicy',
  'internal/capmanifest',
  'internal/automaton',
];
const SIBLING_REPOS = ['nektar', 'nektar-core', 'nektar-memory', 'nektar-hermes', 'nektar-obsidian'];

function parseArgs(argv) {
  const opts = { rootDir: process.cwd(), withSiblings: false, days: 30, pretty: false, recordBaseline: false };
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
      cwd, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'], maxBuffer: 16 * 1024 * 1024,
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
    for (const expanded of expandBraces(`${pre}${part}${post}`)) out.push(expanded);
  }
  return out;
}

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
    try { entries = fs.readdirSync(absDir, { withFileTypes: true }); } catch { return; }
    for (const ent of entries) {
      if (SKIP_DIRS.has(ent.name)) continue;
      const absPath = path.join(absDir, ent.name);
      const relPath = relPrefix ? `${relPrefix}/${ent.name}` : ent.name;
      if (ent.isDirectory()) walk(absPath, relPath);
      else if (ent.isFile()) {
        files.push({
          repo: repo.name, repoDir: repo.dir, relPath, fullKey: `${repo.name}/${relPath}`,
          basename: ent.name, absPath, ext: path.extname(ent.name).toLowerCase(),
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
  for (const line of text.split(/\r?\n/)) if (line.trim().length > 0) n++;
  return n;
}

function parseFrontmatter(mdText) {
  const fm = {};
  const m = mdText.match(/^---\r?\n([\s\S]*?)\r?\n---\r?\n/);
  if (!m) return { frontmatter: fm, body: mdText, bodyStartLine: 1 };
  for (const line of m[1].split(/\r?\n/)) {
    const idx = line.indexOf(':');
    if (idx > 0) fm[line.slice(0, idx).trim()] = line.slice(idx + 1).trim();
  }
  return { frontmatter: fm, body: mdText.slice(m[0].length), bodyStartLine: m[0].split(/\r?\n/).length };
}

function resolveSubsystemTargets(subsystemRaw, primaryRepoName, allFiles) {
  if (!subsystemRaw || subsystemRaw === 'product-thesis' || subsystemRaw === 'system-blueprint') return [];
  const chunks = subsystemRaw.split('+').map((s) => s.trim()).filter(Boolean);
  const targets = [];
  for (const chunk of chunks) {
    for (const exp of expandBraces(chunk)) {
      const cleaned = exp.replace(/^\/+|\/+$/g, '');
      let repoName = primaryRepoName;
      let relPrefix = cleaned;
      const firstSlash = cleaned.indexOf('/');
      if (SIBLING_REPOS.includes(cleaned)) {
        repoName = cleaned;
        relPrefix = '';
      } else if (firstSlash > 0) {
        const maybeRepo = cleaned.slice(0, firstSlash);
        if (SIBLING_REPOS.includes(maybeRepo)) {
          repoName = maybeRepo;
          relPrefix = cleaned.slice(firstSlash + 1);
        }
      }
      const matched = allFiles.filter(
        (f) => f.repo === repoName && (
          relPrefix === '' ||
          f.relPath === relPrefix ||
          f.relPath.startsWith(`${relPrefix}/`) ||
          f.relPath.startsWith(`${relPrefix}.`) ||
          f.relPath.startsWith(`${relPrefix}_`)
        )
      );
      targets.push({ repo: repoName, pattern: relPrefix, matchedCount: matched.length, matched });
    }
  }
  return targets;
}

function buildTestIndex(allFiles, fileCache) {
  const tests = new Set();
  for (const f of allFiles) {
    const isTest = f.basename.endsWith('_test.go') || f.basename.startsWith('test_') || f.basename.endsWith('.test.mjs') || f.basename.endsWith('.test.ts');
    if (!isTest) continue;
    if (!fileCache.has(f.absPath)) {
      try { fileCache.set(f.absPath, fs.readFileSync(f.absPath, 'utf8')); } catch { continue; }
    }
    const txt = fileCache.get(f.absPath);
    let m;
    const goRe = /\bfunc\s+(Test[A-Za-z0-9_]+)\s*\(/g;
    while ((m = goRe.exec(txt)) !== null) tests.add(m[1]);
    const pyRe = /\bclass\s+(Test[A-Za-z0-9_]+|[A-Za-z0-9_]+Tests)\b|\bdef\s+(test_[A-Za-z0-9_]+)\s*\(/g;
    while ((m = pyRe.exec(txt)) !== null) tests.add(m[1] || m[2]);
  }
  return tests;
}

function packageExistsAndContainsSymbol(pkgRef, symbolLeaf, allFiles, fileCache, primaryRepoName) {
  const norm = pkgRef.replace(/\\/g, '/').replace(/^\/+|\/+$/g, '');
  let repo = primaryRepoName;
  let relDir = norm;
  const slash = norm.indexOf('/');
  if (SIBLING_REPOS.includes(norm)) {
    repo = norm;
    relDir = '';
  } else if (slash > 0 && SIBLING_REPOS.includes(norm.slice(0, slash))) {
    repo = norm.slice(0, slash);
    relDir = norm.slice(slash + 1);
  }
  const pkgFiles = allFiles.filter(
    (f) => f.repo === repo && CODE_EXTS.has(f.ext) && !f.basename.endsWith('_test.go') && !f.relPath.startsWith('tests/') &&
      (relDir === '' || f.relPath === relDir || f.relPath.startsWith(`${relDir}/`))
  );
  if (pkgFiles.length === 0) {
    return { pkgExists: false, symbolFound: false };
  }
  if (!symbolLeaf) return { pkgExists: true, symbolFound: true };
  return { pkgExists: true, symbolFound: searchFiles(pkgFiles, symbolLeaf, fileCache).symbolFound };
}

function searchFiles(files, symbolLeaf, fileCache) {
  const escaped = symbolLeaf.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const wordRe = new RegExp(`\\b${escaped}\\b`);
  for (const f of files) {
    if (!fileCache.has(f.absPath)) {
      try { fileCache.set(f.absPath, fs.readFileSync(f.absPath, 'utf8')); } catch { continue; }
    }
    if (wordRe.test(fileCache.get(f.absPath))) return { pkgExists: true, symbolFound: true };
  }
  return { pkgExists: true, symbolFound: false };
}

function auditSpecAnchors(specRel, mdText, allFiles, testIndex, fileCache, primaryRepoName) {
  const lines = mdText.split(/\r?\n/);
  const anchors = [];

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const specLine = i + 1;

    // 1. Chokepoints: `pkg/path` (`Sym1`, `Type.Sym2`), ...
    if (/^\s+-\s+Chokepoints?:/i.test(line)) {
      const pairRe = /`([A-Za-z0-9_.-]+(?:\/[A-Za-z0-9_.-]+)*)`\s*\(([^)]+)\)/g;
      let m;
      while ((m = pairRe.exec(line)) !== null) {
        const pkgRef = m[1];
        const syms = m[2].match(/`([A-Za-z_][A-Za-z0-9_.]*)`/g) || [];
        if (syms.length === 0) {
          const chk = packageExistsAndContainsSymbol(pkgRef, null, allFiles, fileCache, primaryRepoName);
          anchors.push({
            spec: specRel, specLine, kind: 'chokepoint_pkg', cited: pkgRef,
            status: chk.pkgExists ? 'EXACT' : 'MISSING_PACKAGE',
          });
          continue;
        }
        for (const s of syms) {
          const rawSym = s.replace(/`/g, '');
          const leaf = rawSym.split('.').pop();
          const chk = packageExistsAndContainsSymbol(pkgRef, leaf, allFiles, fileCache, primaryRepoName);
          anchors.push({
            spec: specRel, specLine, kind: 'chokepoint_sym', cited: `${pkgRef}:${rawSym}`,
            status: !chk.pkgExists ? 'MISSING_PACKAGE' : chk.symbolFound ? 'EXACT' : 'MISSING_SYMBOL',
          });
        }
      }
    }

    // 2. Evidence: `TestName`, ...
    if (/^\s+-\s+Evidence:/i.test(line)) {
      const tMatches = line.match(/`(Test[A-Za-z0-9_]+|[A-Za-z0-9_]+Tests|test_[A-Za-z0-9_]+)`/g) || [];
      for (const tm of tMatches) {
        const name = tm.replace(/`/g, '');
        anchors.push({
          spec: specRel, specLine, kind: 'test_evidence', cited: name,
          status: testIndex.has(name) ? 'EXACT' : 'MISSING_TEST',
        });
      }
    }

    // 3. Explicit Const = NumericValue claims
    const constRe = /`([A-Za-z_][A-Za-z0-9_.]*)\s*=\s*(\d+)`/g;
    let cm;
    while ((cm = constRe.exec(line)) !== null) {
      const sym = cm[1].split('.').pop();
      const expected = cm[2];
      // Verify across non-test Go files if unambiguous
      let matched = false;
      let actualMismatch = null;
      const defRe = new RegExp(`\\b${sym}\\b\\s*=\\s*(\\d+)`);
      for (const f of allFiles) {
        if (f.ext !== '.go' || f.basename.endsWith('_test.go')) continue;
        if (!fileCache.has(f.absPath)) {
          try { fileCache.set(f.absPath, fs.readFileSync(f.absPath, 'utf8')); } catch { continue; }
        }
        const hit = fileCache.get(f.absPath).match(defRe);
        if (hit) {
          if (hit[1] === expected) matched = true;
          else actualMismatch = `${f.fullKey} (${hit[1]})`;
        }
      }
      if (!matched && actualMismatch) {
        anchors.push({
          spec: specRel, specLine, kind: 'constant_value', cited: `${sym} = ${expected}`,
          status: 'VALUE_MISMATCH', actual: actualMismatch,
        });
      }
    }
  }
  return anchors;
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
    const recentCommitsRaw = runGit(primaryRepo.dir, ['log', `--since=${days}.days`, '--oneline', '--', pkgRel]);
    const baseName = path.basename(pkgRel);
    const freezeRe = new RegExp(`(NoOffThesis|OffThesis|Frozen|Freeze)[\\s\\S]{0,600}"${baseName}"`, 'i');
    const mechanicallyFrozenInArchTest = freezeRe.test(archCombined);

    let status;
    if (prodFiles.length > 0) status = 'REINTRODUCED_OFF_THESIS_PKG';
    else if (!mechanicallyFrozenInArchTest) status = 'ABSENT_PROSE_ONLY';
    else if (dirtyRaw.length > 0) status = 'ABSENT_BANNED_WITH_LOCAL_DIFF';
    else status = 'ABSENT_BANNED_LOCKED';

    results.push({
      package: `${primaryRepo.name}/${pkgRel}`,
      prodFiles: prodFiles.length,
      prodLoc,
      exportedSymbols: exportedCount,
      dirtyWorkingTree: dirtyRaw.length > 0,
      commitsLastNDays: recentCommitsRaw ? recentCommitsRaw.split(/\r?\n/).filter(Boolean).length : 0,
      mechanicallyFrozenInArchTest,
      status,
    });
  }
  return results;
}

function auditSurfaceTerminology(allFiles) {
  const hits = [];
  const surfaceFiles = allFiles.filter((f) => {
    if (!['.md', '.html', '.txt', '.go', '.py', '.ts', '.mjs', '.yaml', '.json'].includes(f.ext)) return false;
    if (f.basename.endsWith('_test.go') || f.basename.startsWith('test_') || f.relPath.startsWith('tests/')) return false;
    if (f.relPath.startsWith('docs/experimental/rfcs/')) return false;
    if (f.relPath.includes('/skills/spec-delta/') || f.relPath.includes('/skills/spec-critic/')) return false;
    return (
      f.relPath === 'README.md' || f.relPath === 'AGENTS.md' || f.relPath === 'SECURITY.md' || f.relPath === 'CONTRIBUTING.md' ||
      f.relPath.startsWith('docs/') || f.relPath.startsWith('site/') || f.relPath.startsWith('skills/') ||
      f.relPath.startsWith('.agents/skills/') || f.relPath.startsWith('cmd/') || f.ext === '.py' ||
      f.relPath.includes('internal/server/mcp')
    );
  });

  const checks = [
    { id: 'RAW_NUMERIC_ACCESS_ZONE', re: /\b(Level\s+(?:25|80)|L(?:25|80)\s+(?:memory|vault|secret|clearance|tier|note))\b/i, negationRe: /never|replac|instead of|ban|avoid/i },
    { id: 'DRIFTED_PRE_PAPER_VOCABULARY', re: /\b(Working Memory|Locked Vault|Access Zones?|Handoff Keys?|Memory-Packs?|Proof Cards?|Shared Brain|Agent Brain)\b/, negationRe: /never|retired|formerly|replaced|instead of|ban|avoid/i },
    { id: 'RETIRED_SITE_VERIFY_OR_HOSTED_LINK', re: /(?:https?:\/\/nektar\.run\/verify|site\/verify\/)/i, negationRe: /never|not\b|removed|forbid|ban|retired|deleted/i },
    { id: 'OFF_THESIS_ROBOT_JUDGE_FRAMING', re: /\bRobot Judge\b/, negationRe: /never|retired|formerly|not\b|avoid|ban/i },
    { id: 'RETIRED_ZIP_OR_COMMUNITY_POOL', re: /\b(VerifyLawBookZip|nektar-lawbook-archive\/v2|export_zip|zipBase64|Community\s+Pools?|CommunityPoolShard)\b/i, negationRe: /never|retired|removed|deleted|banned|replaced|no longer|forbid|not\b|avoid|eliminating|instead of|omitted/i },
  ];

  for (const sf of surfaceFiles) {
    let text;
    try { text = fs.readFileSync(sf.absPath, 'utf8'); } catch { continue; }
    const lines = text.split(/\r?\n/);
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      for (const chk of checks) {
        if (chk.re.test(line) && !chk.negationRe.test(line)) {
          hits.push({ rule: chk.id, file: sf.fullKey, line: i + 1, snippet: line.trim().slice(0, 140) });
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
        for (const mf of t.matched) dirs.add(`${mf.repo}:${path.posix.dirname(mf.relPath)}`);
      }
      let totalTests = 0;
      let negativeTests = 0;
      for (const key of dirs) {
        const [repoName, dirRel] = key.split(':');
        const testFiles = allFiles.filter(
          (f) => f.repo === repoName && (dirRel === '.' ? !f.relPath.includes('/') : f.relPath.startsWith(`${dirRel}/`)) && f.basename.endsWith('_test.go')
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
  const primaryRepo = repos.find((r) => fs.existsSync(path.join(r.dir, 'docs', 'specs'))) || repos[0];
  const allFiles = repos.flatMap((r) => indexRepoFiles(r));
  const fileCache = new Map();
  const testIndex = buildTestIndex(allFiles, fileCache);

  const specDir = path.join(primaryRepo.dir, 'docs', 'specs');
  const specFiles = fs.existsSync(specDir)
    ? fs.readdirSync(specDir).filter((n) => n.endsWith('.md')).sort().map((n) => path.join(specDir, n))
    : [];

  const allAnchors = [];
  const specSummaries = [];

  for (const sp of specFiles) {
    const specRel = toPosix(path.relative(primaryRepo.dir, sp));
    const mdText = fs.readFileSync(sp, 'utf8');
    const { frontmatter } = parseFrontmatter(mdText);
    const subsystemTargets = resolveSubsystemTargets(frontmatter.subsystem || '', primaryRepo.name, allFiles);
    const preferredFiles = subsystemTargets.flatMap((t) => t.matched);
    const anchors = auditSpecAnchors(specRel, mdText, allFiles, testIndex, fileCache, primaryRepo.name);
    allAnchors.push(...anchors);

    const invariantMatches = mdText.match(/^-\s+\*\*I\d+\s+[—–-]/gm);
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
        if (matchedSet.has(fileRel)) dirtySubsystemFiles.push({ file: `${repo.name}/${fileRel}`, gitStatus: status });
      }
    }

    specSummaries.push({
      spec: specRel,
      subsystem: frontmatter.subsystem || 'global',
      altitude: frontmatter.altitude || 'unknown',
      status: frontmatter.status || 'unknown',
      updated: frontmatter.updated || null,
      invariantCount: invariantMatches ? invariantMatches.length : 0,
      subsystemTargets: subsystemTargets.map((t) => ({ repo: t.repo, pattern: t.pattern, matchedFiles: t.matchedCount, matched: t.matched })),
      anchorsTotal: anchors.length,
      anchorsExact: anchors.filter((a) => a.status === 'EXACT').length,
      anchorIssues: anchors.filter((a) => a.status !== 'EXACT'),
      dirtySubsystemFiles,
    });
  }

  const fitness = auditFitnessAndNegativeTests(repos, allFiles, specSummaries);
  const frozenBoundaryDelta = auditFrozenBoundaries(primaryRepo, allFiles, fitness.archTexts, opts.days);
  const terminologyAndSurfaceDelta = auditSurfaceTerminology(allFiles);

  const baselinePath = path.join(primaryRepo.dir, '.agents', 'spec-baseline.json');
  let baselineDelta = null;
  if (fs.existsSync(baselinePath)) {
    try {
      const prev = JSON.parse(fs.readFileSync(baselinePath, 'utf8'));
      const frozenGrowth = [];
      for (const cur of frozenBoundaryDelta) {
        const old = (prev.frozenPackages || []).find((p) => p.package === cur.package);
        if (old && (cur.prodLoc > old.prodLoc || cur.exportedSymbols > old.exportedSymbols)) {
          frozenGrowth.push({ package: cur.package, locDelta: cur.prodLoc - old.prodLoc, exportDelta: cur.exportedSymbols - old.exportedSymbols });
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
      repos: repos.map((r) => ({ name: r.name, headSha: runGit(r.dir, ['rev-parse', 'HEAD']) })),
      specs: specSummaries.map((s) => ({
        spec: s.spec, updated: s.updated, anchorsTotal: s.anchorsTotal, anchorsExact: s.anchorsExact,
      })),
      frozenPackages: frozenBoundaryDelta.map((f) => ({
        package: f.package, prodFiles: f.prodFiles, prodLoc: f.prodLoc, exportedSymbols: f.exportedSymbols,
      })),
    };
    fs.mkdirSync(path.dirname(baselinePath), { recursive: true });
    fs.writeFileSync(baselinePath, `${JSON.stringify(snapshot, null, 2)}\n`, 'utf8');
  }

  const totalAnchors = allAnchors.length || 1;
  const exactAnchors = allAnchors.filter((a) => a.status === 'EXACT').length;
  const brokenAnchors = allAnchors.length - exactAnchors;
  const anchorScore = Math.max(0, Math.round(30 * (1 - brokenAnchors / totalAnchors)));
  const frozenReintroduced = frozenBoundaryDelta.filter((f) => f.status === 'REINTRODUCED_OFF_THESIS_PKG').length;
  const frozenUnratcheted = frozenBoundaryDelta.filter((f) => !f.mechanicallyFrozenInArchTest).length;
  const frozenDirtyUnratcheted = frozenBoundaryDelta.filter((f) => f.dirtyWorkingTree && !f.mechanicallyFrozenInArchTest).length;
  const boundaryScore = Math.max(0, 20 - frozenReintroduced * 8 - frozenUnratcheted * 4 - frozenDirtyUnratcheted * 3);
  const surfaceScore = Math.max(0, 20 - terminologyAndSurfaceDelta.length * 3);
  const weakNegSpecs = fitness.perSpecTestHealth.filter((p) => p.adversarialOrNegativeTests < p.invariantsDeclared).length;
  const fitnessScore = Math.max(0, 30 - weakNegSpecs * 6);
  const totalScore = anchorScore + boundaryScore + surfaceScore + fitnessScore;

  const report = {
    scannedAt: new Date().toISOString(),
    repos: repos.map((r) => ({ name: r.name, dir: toPosix(r.dir), headSha: runGit(r.dir, ['rev-parse', '--short', 'HEAD']) })),
    alignmentScore: {
      total: totalScore,
      max: 100,
      breakdown: {
        anchorFidelity: `${anchorScore}/30`,
        frozenBoundaryDiscipline: `${boundaryScore}/20`,
        surfaceAndTerminologyAlignment: `${surfaceScore}/20`,
        fitnessAndAdversarialTestCoverage: `${fitnessScore}/30`,
      },
      note: 'Mechanical pre-scan score (max 100) checks chokepoint/Test* anchors, terminology, and banned-directory absence ONLY — NOT semantic compliance. Pair with spec-critic-lint and Phase 2 entrypoint/mutation audits.',
    },
    anchorSummary: {
      total: allAnchors.length,
      exact: exactAnchors,
      broken: brokenAnchors,
      issues: allAnchors.filter((a) => a.status !== 'EXACT'),
    },
    specs: specSummaries.map((s) => ({
      spec: s.spec, altitude: s.altitude, subsystem: s.subsystem, status: s.status, updated: s.updated,
      invariantCount: s.invariantCount,
      subsystemTargets: s.subsystemTargets.map(({ repo, pattern, matchedFiles }) => ({ repo, pattern, matchedFiles })),
      anchorsTotal: s.anchorsTotal, anchorsExact: s.anchorsExact, anchorIssuesCount: s.anchorIssues.length,
      dirtySubsystemFiles: s.dirtySubsystemFiles,
    })),
    frozenBoundaryDelta,
    terminologyAndSurfaceDelta,
    fitnessGateDelta: { archTests: fitness.archTests.map(({ repo, file, count }) => ({ repo, file, count })), perSpecTestHealth: fitness.perSpecTestHealth },
    baselineDelta,
    baselineRecorded: opts.recordBaseline ? toPosix(baselinePath) : null,
  };

  process.stdout.write(`${JSON.stringify(report, null, opts.pretty ? 2 : 0)}\n`);
}

main();
