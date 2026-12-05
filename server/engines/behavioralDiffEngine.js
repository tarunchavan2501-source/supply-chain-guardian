// Behavioral Diff Engine (vN vs vN+1)
// Compares two versions of a package to detect new network calls, new install scripts,
// obfuscated code, and new sensitive permissions (e.g. xz-backdoor style attacks).

const { BEHAVIORAL_DIFF_SAMPLES } = require('../data/demoData');

const BEHAVIOR_RULES = [
  {
    id: 'NETWORK_CALL',
    category: 'New Network Call',
    severity: 'HIGH',
    regex: /\b(https?\.(?:request|get)|fetch\s*\(|net\.connect|dns\.resolve|axios\.)/g,
    description: 'Outbound network communication capability'
  },
  {
    id: 'OBFUSCATED_CODE',
    category: 'Obfuscated / Dynamic Eval',
    severity: 'CRITICAL',
    regex: /\b(eval\s*\(|new\s+Function\s*\(|Buffer\.from\([^)]*['"]base64['"]\)|_0x[a-f0-9]{3,})/g,
    description: 'Dynamic code execution or base64/hex obfuscated payload'
  },
  {
    id: 'CHILD_PROCESS',
    category: 'Shell / Process Execution',
    severity: 'CRITICAL',
    regex: /\b(child_process|execSync\s*\(|exec\s*\(|spawnSync\s*\(|spawn\s*\()/g,
    description: 'Spawns OS shell commands or child processes'
  },
  {
    id: 'ENV_SECRET_ACCESS',
    category: 'Sensitive Env / Secret Access',
    severity: 'HIGH',
    regex: /\bprocess\.env\.(AWS_SECRET_ACCESS_KEY|NPM_TOKEN|GITHUB_TOKEN|DATABASE_URL|SECRET|CI)\b/g,
    description: 'Reads sensitive CI/cloud credentials from environment'
  },
  {
    id: 'FS_WRITE',
    category: 'Filesystem Mutation',
    severity: 'MEDIUM',
    regex: /\b(fs\.(?:writeFile|appendFile|unlink|chmod)|writeFileSync)\b/g,
    description: 'Writes or modifies files on disk'
  }
];

function extractSignals(code, packageJson = {}) {
  const signals = [];
  const lines = (code || '').split('\n');

  for (const rule of BEHAVIOR_RULES) {
    lines.forEach((line, idx) => {
      const matches = line.match(rule.regex);
      if (matches) {
        signals.push({
          ruleId: rule.id,
          category: rule.category,
          severity: rule.severity,
          description: rule.description,
          line: idx + 1,
          match: matches[0],
          snippet: line.trim()
        });
      }
    });
  }

  const scripts = packageJson.scripts || {};
  const installHooks = ['preinstall', 'install', 'postinstall', 'prepare'].filter(k => Boolean(scripts[k]));
  for (const hook of installHooks) {
    signals.push({
      ruleId: 'INSTALL_SCRIPT',
      category: 'Lifecycle Install Script',
      severity: 'CRITICAL',
      description: `Runs "${hook}" automatically during npm install`,
      line: null,
      match: `${hook}: ${scripts[hook]}`,
      snippet: `"${hook}": "${scripts[hook]}"`
    });
  }

  return signals;
}

function diffPackageVersions({ packageName, fromVersion, toVersion, vN, vNPlus1 }) {
  const beforeSignals = extractSignals(vN.code, vN.packageJson);
  const afterSignals = extractSignals(vNPlus1.code, vNPlus1.packageJson);

  const beforeKeys = new Set(beforeSignals.map(s => `${s.ruleId}:${s.match}`));
  const newBehaviors = afterSignals.filter(s => !beforeKeys.has(`${s.ruleId}:${s.match}`));

  const criticalCount = newBehaviors.filter(b => b.severity === 'CRITICAL').length;
  const highCount = newBehaviors.filter(b => b.severity === 'HIGH').length;

  const verdict = criticalCount > 0 ? 'BLOCK_SUSPICIOUS_UPDATE' : highCount > 0 ? 'WARN_REVIEW_REQUIRED' : 'SAFE_UPDATE';
  const riskDelta = Math.min(100, criticalCount * 35 + highCount * 20 + newBehaviors.length * 5);

  return {
    packageName,
    fromVersion,
    toVersion,
    verdict,
    riskDelta,
    beforeCount: beforeSignals.length,
    afterCount: afterSignals.length,
    newBehaviors,
    summary: newBehaviors.length === 0
      ? `No new privileged behaviors, network calls, or install scripts introduced between ${fromVersion} and ${toVersion}.`
      : `Detected ${newBehaviors.length} newly introduced behavior(s) in ${toVersion} (${criticalCount} critical, ${highCount} high) — resembles supply-chain backdoor injection.`
  };
}

function getSampleBehavioralDiff(packageName) {
  const sample = BEHAVIORAL_DIFF_SAMPLES[packageName] || BEHAVIORAL_DIFF_SAMPLES['event-stream-helper'];
  return {
    ...diffPackageVersions(sample),
    vNCode: sample.vN.code,
    vNPlus1Code: sample.vNPlus1.code,
    vNScripts: sample.vN.packageJson.scripts,
    vNPlus1Scripts: sample.vNPlus1.packageJson.scripts
  };
}

module.exports = {
  diffPackageVersions,
  getSampleBehavioralDiff
};
