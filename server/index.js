const express = require('express');
const cors = require('cors');
const { REPOS, BEHAVIORAL_DIFF_SAMPLES, PACKAGE_CATALOG } = require('./data/demoData');
const { generateCycloneDxSbom } = require('./engines/sbomEngine');
const { analyzeRepoReachability, analyzeCustomCodeReachability } = require('./engines/reachabilityEngine');
const { computeTrustScore } = require('./engines/trustScoreEngine');
const { getSampleBehavioralDiff, diffPackageVersions } = require('./engines/behavioralDiffEngine');
const { DEFAULT_POLICIES, compileNaturalLanguageToRego, simulatePolicyDryRun } = require('./engines/policyEngine');
const { signDecisionAttestation, verifyAttestation, getAttestations, getPublicKeyPem, KEY_ID } = require('./engines/attestationEngine');
const { buildBlastRadiusGraph, getPackageBlastRadius } = require('./engines/blastRadiusEngine');
const { THREAT_ADVISORIES, rescanAllSbomsForAdvisory } = require('./engines/threatFeedEngine');
const { generateComplianceReport } = require('./engines/complianceEngine');
const { sanitizeUntrustedText } = require('./engines/promptShieldEngine');
const { evaluatePullRequest } = require('./engines/prGateEngine');

const app = express();
app.use(cors());
app.use(express.json({ limit: '2mb' }));

// In-memory policy store initialized with defaults
const policies = [...DEFAULT_POLICIES];

// 1. Dashboard Overview: repos, risk scores, reachability noise reduction stats
app.get('/api/dashboard', (req, res) => {
  let totalCves = 0;
  let reachableCves = 0;

  const repoSummaries = REPOS.map(repo => {
    const findings = analyzeRepoReachability(repo);
    totalCves += findings.length;
    const repoReachable = findings.filter(f => f.reachable);
    reachableCves += repoReachable.length;

    const avgTrust = Math.round(
      repo.dependencies.reduce((sum, d) => sum + computeTrustScore(d.name).score, 0) / repo.dependencies.length
    );

    const gplCount = repo.dependencies.filter(d => (d.license || '').includes('GPL')).length;
    const riskScore = Math.min(
      100,
      repoReachable.length * 28 + (findings.length - repoReachable.length) * 4 + gplCount * 18 + Math.max(0, 75 - avgTrust)
    );

    return {
      id: repo.id,
      name: repo.name,
      team: repo.team,
      criticality: repo.criticality,
      language: repo.language,
      lastScan: repo.lastScan,
      dependencyCount: repo.dependencies.length,
      totalCves: findings.length,
      reachableCves: repoReachable.length,
      suppressedCves: findings.length - repoReachable.length,
      avgTrustScore: avgTrust,
      gplCount,
      riskScore,
      riskLevel: riskScore >= 60 ? 'HIGH' : riskScore >= 30 ? 'MEDIUM' : 'LOW',
      findings
    };
  });

  const noiseReductionPct = totalCves > 0 ? Math.round(((totalCves - reachableCves) / totalCves) * 100) : 0;

  res.json({
    metrics: {
      totalRepos: REPOS.length,
      totalCves,
      reachableCves,
      suppressedCves: totalCves - reachableCves,
      noiseReductionPct,
      activePolicies: policies.filter(p => p.status === 'ACTIVE').length,
      signedAttestations: getAttestations().length
    },
    repos: repoSummaries
  });
});

// 2. CycloneDX SBOM per repo
app.get('/api/sbom/:repoId', (req, res) => {
  const repo = REPOS.find(r => r.id === req.params.repoId);
  if (!repo) return res.status(404).json({ error: 'Repo not found' });
  res.json(generateCycloneDxSbom(repo));
});

// 3. Reachability-Aware Triage (custom code or repo)
app.post('/api/reachability/analyze', (req, res) => {
  const { packageName, vulnerableSymbol, sourceCode } = req.body;
  if (!packageName || !vulnerableSymbol || !sourceCode) {
    return res.status(400).json({ error: 'packageName, vulnerableSymbol, and sourceCode are required' });
  }
  res.json(analyzeCustomCodeReachability({ packageName, vulnerableSymbol, sourceCode }));
});

// 4. Package Trust Score
app.get('/api/trust/:packageName', (req, res) => {
  res.json(computeTrustScore(req.params.packageName));
});

app.get('/api/trust', (req, res) => {
  const allPackages = Object.keys(PACKAGE_CATALOG).map(pkg => computeTrustScore(pkg));
  allPackages.sort((a, b) => a.score - b.score);
  res.json(allPackages);
});

// 5. Behavioral Diff (vN vs vN+1)
app.get('/api/behavioral-diff/samples/:packageName', (req, res) => {
  res.json(getSampleBehavioralDiff(req.params.packageName));
});

app.get('/api/behavioral-diff/samples', (req, res) => {
  res.json(Object.keys(BEHAVIORAL_DIFF_SAMPLES));
});

app.post('/api/behavioral-diff/analyze', (req, res) => {
  const { packageName, fromVersion, toVersion, vNCode, vNPlus1Code, vNScripts, vNPlus1Scripts } = req.body;
  res.json(diffPackageVersions({
    packageName: packageName || 'custom-pkg',
    fromVersion: fromVersion || '1.0.0',
    toVersion: toVersion || '1.0.1',
    vN: { code: vNCode || '', packageJson: { scripts: vNScripts || {} } },
    vNPlus1: { code: vNPlus1Code || '', packageJson: { scripts: vNPlus1Scripts || {} } }
  }));
});

// 6. Natural Language to Policy (OPA/Rego) + Policy Simulation (Dry Run)
app.get('/api/policies', (req, res) => {
  res.json(policies);
});

app.post('/api/policies/compile', (req, res) => {
  const { naturalLanguage } = req.body;
  if (!naturalLanguage) return res.status(400).json({ error: 'naturalLanguage is required' });
  const compiled = compileNaturalLanguageToRego(naturalLanguage);
  const dryRun = simulatePolicyDryRun(compiled);
  res.json({ compiled, dryRun });
});

app.post('/api/policies/approve', (req, res) => {
  const { compiled } = req.body;
  if (!compiled || !compiled.rego) return res.status(400).json({ error: 'compiled policy is required' });
  const newPolicy = {
    id: `pol-${Date.now().toString(36)}`,
    ...compiled,
    status: 'ACTIVE',
    createdAt: new Date().toISOString()
  };
  policies.unshift(newPolicy);
  res.json(newPolicy);
});

app.post('/api/policies/:id/simulate', (req, res) => {
  const pol = policies.find(p => p.id === req.params.id);
  if (!pol) return res.status(404).json({ error: 'Policy not found' });
  res.json(simulatePolicyDryRun(pol));
});

// 7. PR & CI Gate + AI Explainer + Auto-Fix PR
app.post('/api/pr-gate/evaluate', (req, res) => {
  const result = evaluatePullRequest(req.body, policies);
  res.json(result);
});

// 8. Blast Radius Map
app.get('/api/blast-radius', (req, res) => {
  res.json(buildBlastRadiusGraph());
});

app.get('/api/blast-radius/:packageName', (req, res) => {
  const item = getPackageBlastRadius(req.params.packageName);
  if (!item) return res.status(404).json({ error: 'Package not found in graph' });
  res.json(item);
});

// 9. Signed Decision Attestations (Sigstore / SLSA-style)
app.get('/api/attestations', (req, res) => {
  res.json({
    keyId: KEY_ID,
    publicKeyPem: getPublicKeyPem(),
    attestations: getAttestations()
  });
});

app.post('/api/attestations/:id/verify', (req, res) => {
  const att = getAttestations().find(a => a.id === req.params.id);
  if (!att) return res.status(404).json({ error: 'Attestation not found' });
  res.json(verifyAttestation(att));
});

// 10. Live Threat Feed Watch
app.get('/api/threat-feed/advisories', (req, res) => {
  res.json(THREAT_ADVISORIES);
});

app.post('/api/threat-feed/rescan', (req, res) => {
  const { advisoryId, customAdvisory } = req.body;
  res.json(rescanAllSbomsForAdvisory(customAdvisory || advisoryId));
});

// 11. Compliance Mapping
app.get('/api/compliance', (req, res) => {
  res.json(generateComplianceReport({
    reposCount: REPOS.length,
    policiesCount: policies.filter(p => p.status === 'ACTIVE').length,
    attestationsCount: getAttestations().length
  }));
});

// 12. Prompt-Injection Shield
app.post('/api/prompt-shield/sanitize', (req, res) => {
  const { text, sourceLabel } = req.body;
  res.json(sanitizeUntrustedText(text, sourceLabel));
});

// 13. Run N Simulations (Batch Stress-Test & Multi-Scenario Runner)
app.post('/api/simulations/batch', (req, res) => {
  const count = Math.max(1, Math.min(50, parseInt(req.body.count, 10) || 10));
  const customScenarios = Array.isArray(req.body.scenarios) ? req.body.scenarios : null;

  const scenarioPool = [
    { repo: 'payments-service', actor: 'ananya.sharma', packageName: 'fast-gpl-tokenizer', version: '1.2.0', license: 'GPL-3.0', hasNewInstallScript: false, hasObfuscation: false },
    { repo: 'auth-gateway', actor: 'rohan.verma', packageName: 'lodahs', version: '4.17.21', license: 'MIT', hasNewInstallScript: true, hasObfuscation: false },
    { repo: 'admin-portal', actor: 'dependabot[bot]', packageName: 'event-stream-helper', version: '2.1.1', license: 'MIT', hasNewInstallScript: true, hasObfuscation: true },
    { repo: 'checkout-web', actor: 'vikram.nair', packageName: 'lodash', version: '4.17.20', license: 'MIT', hasNewInstallScript: false, hasObfuscation: false },
    { repo: 'payments-service', actor: 'priya.iyer', packageName: 'stripe', version: '14.12.0', license: 'MIT', hasNewInstallScript: false, hasObfuscation: false },
    { repo: 'ml-inference-api', actor: 'arjun.mehta', packageName: 'axios', version: '1.7.7', license: 'MIT', hasNewInstallScript: false, hasObfuscation: false },
    { repo: 'auth-gateway', actor: 'neha.kulkarni', packageName: 'jsonwebtoken', version: '8.5.1', license: 'MIT', hasNewInstallScript: false, hasObfuscation: false },
    { repo: 'checkout-web', actor: 'kabir.singh', packageName: 'uuid', version: '9.0.1', license: 'MIT', hasNewInstallScript: false, hasObfuscation: false }
  ];

  const runs = [];
  for (let i = 0; i < count; i++) {
    const input = customScenarios && customScenarios[i]
      ? customScenarios[i]
      : { ...scenarioPool[i % scenarioPool.length], prNumber: 500 + i };
    const result = evaluatePullRequest(input, policies);
    runs.push({
      index: i + 1,
      prNumber: result.prNumber,
      repo: result.repo,
      packageName: result.packageName,
      version: result.version,
      license: result.license,
      decision: result.decision,
      trustScore: result.trust.score,
      injectionBlocked: result.promptShield.injectionDetected,
      riskAvoidedInrLakhs: result.estimatedRiskAvoidedInrLakhs,
      attestationId: result.attestation.id,
      reason: result.reasons[0] || 'Passed all checks'
    });
  }

  const blocked = runs.filter(r => r.decision === 'BLOCK').length;
  const totalInrLakhs = runs.reduce((acc, r) => acc + r.riskAvoidedInrLakhs, 0);

  res.json({
    totalRun: runs.length,
    blockedCount: blocked,
    allowedCount: runs.length - blocked,
    totalRiskAvoidedInrLakhs: totalInrLakhs,
    executedAtIST: new Date().toLocaleString('en-IN', { timeZone: 'Asia/Kolkata' }) + ' IST',
    runs
  });
});

// 14. Add Custom Repository dynamically
app.post('/api/repos', (req, res) => {
  const { name, team, criticality = 'HIGH', language = 'Node.js / TypeScript', dependencies = [] } = req.body;
  if (!name || !team) return res.status(400).json({ error: 'name and team are required' });
  const id = name.toLowerCase().replace(/[^a-z0-9-]+/g, '-');
  const newRepo = {
    id,
    name,
    team,
    criticality,
    language,
    lastScan: new Date().toISOString(),
    sourceFiles: { 'src/index.ts': `// Registered service: ${name}\n` },
    dependencies: dependencies.length > 0 ? dependencies : [
      { name: 'axios', version: '1.7.7', license: 'MIT', direct: true },
      { name: 'lodash', version: '4.17.21', license: 'MIT', direct: true }
    ]
  };
  REPOS.push(newRepo);
  res.json(newRepo);
});

// 15. CERT-In 6-Hour Incident Dossier Generator
app.get('/api/cert-in/dossier', (req, res) => {
  const affected = [];
  for (const repo of REPOS) {
    const findings = analyzeRepoReachability(repo).filter(f => f.reachable);
    for (const f of findings) {
      affected.push({
        repo: repo.name,
        team: repo.team,
        criticality: repo.criticality,
        cveId: f.cveId,
        package: `${f.package}@${f.installedVersion}`,
        severity: f.severity,
        callSites: f.callSites
      });
    }
  }
  res.json({
    mandate: 'CERT-In Cyber Security Directions (28.04.2022) — 6-Hour Reporting Window',
    generatedAtIST: new Date().toLocaleString('en-IN', { timeZone: 'Asia/Kolkata' }) + ' IST',
    reportingDeadlineHours: 6,
    incidentCategory: 'Supply Chain / Vulnerable Software Component',
    reachableIncidentsCount: affected.length,
    affectedServices: affected,
    recommendedAction: 'Merge Guardian Auto-Fix PRs and attach Ed25519 signed attestations to CERT-In incident portal.'
  });
});

// 16. Real-Life Live NPM Registry Inspector
app.get('/api/npm/inspect/:packageName', async (req, res) => {
  const pkg = req.params.packageName.trim();
  if (!pkg) return res.status(400).json({ error: 'Package name required' });
  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 3500);
    const resp = await fetch(`https://registry.npmjs.org/${encodeURIComponent(pkg)}/latest`, {
      signal: controller.signal
    });
    clearTimeout(timer);
    if (!resp.ok) {
      return res.status(404).json({ error: `Package "${pkg}" not found on npmjs.org` });
    }
    const data = await resp.json();
    const scripts = data.scripts || {};
    const hasInstallScript = Boolean(scripts.preinstall || scripts.install || scripts.postinstall);
    res.json({
      source: 'live-npmjs-registry',
      name: data.name,
      version: data.version,
      license: typeof data.license === 'string' ? data.license : (data.license?.type || 'UNKNOWN'),
      description: data.description || '',
      maintainersCount: Array.isArray(data.maintainers) ? data.maintainers.length : 1,
      hasInstallScript,
      homepage: data.homepage || null
    });
  } catch (err) {
    res.json({
      source: 'offline-fallback',
      name: pkg,
      version: '1.0.0',
      license: 'MIT',
      description: 'Live npm registry unreachable; using local fallback metadata.',
      maintainersCount: 1,
      hasInstallScript: false
    });
  }
});

const PORT = process.env.PORT || 4000;
app.listen(PORT, () => {
  console.log(`Supply Chain Guardian API running on http://localhost:${PORT}`);
});
