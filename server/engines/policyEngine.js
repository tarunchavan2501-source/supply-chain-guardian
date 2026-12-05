// Natural Language to Policy (OPA/Rego) Engine + Policy Simulation (Dry Run)

const { HISTORICAL_PRS } = require('../data/demoData');

const DEFAULT_POLICIES = [
  {
    id: 'pol-gpl-payments',
    name: 'Block Copyleft (GPL) in Payments',
    naturalLanguage: 'Block any GPL package in the payments service',
    targetRepo: 'payments-service',
    ruleType: 'BLOCK_LICENSE',
    params: { licenses: ['GPL-3.0', 'GPL-2.0', 'AGPL-3.0'] },
    status: 'ACTIVE',
    createdAt: '2026-11-01T10:00:00Z',
    rego: `package guardian.policy.gpl_payments

import rego.v1

deny contains msg if {
  input.repo == "payments-service"
  some dep in input.dependencies
  startswith(dep.license, "GPL")
  msg := sprintf("Blocked GPL-licensed package '%s' (%s) in payments-service", [dep.name, dep.license])
}`
  },
  {
    id: 'pol-install-scripts',
    name: 'Block Obfuscated or New Install Scripts',
    naturalLanguage: 'Block packages with new install scripts or obfuscated code',
    targetRepo: '*',
    ruleType: 'BLOCK_BEHAVIOR',
    params: { blockInstallScripts: true, blockObfuscation: true },
    status: 'ACTIVE',
    createdAt: '2026-11-05T12:30:00Z',
    rego: `package guardian.policy.install_scripts

import rego.v1

deny contains msg if {
  some dep in input.dependencies
  dep.hasNewInstallScript == true
  msg := sprintf("Blocked '%s': introduces new lifecycle install script", [dep.name])
}

deny contains msg if {
  some dep in input.dependencies
  dep.hasObfuscation == true
  msg := sprintf("Blocked '%s': obfuscated payload detected", [dep.name])
}`
  }
];

function compileNaturalLanguageToRego(naturalLanguage) {
  const text = naturalLanguage.trim();
  const lower = text.toLowerCase();

  // Detect repo scope
  let targetRepo = '*';
  const repoMatches = [
    { key: 'payment', repo: 'payments-service' },
    { key: 'auth', repo: 'auth-gateway' },
    { key: 'checkout', repo: 'checkout-web' },
    { key: 'ml', repo: 'ml-inference-api' },
    { key: 'admin', repo: 'admin-portal' }
  ];
  for (const m of repoMatches) {
    if (lower.includes(m.key)) {
      targetRepo = m.repo;
      break;
    }
  }

  // 1. License rule (GPL / AGPL / copyleft)
  if (lower.includes('gpl') || lower.includes('license') || lower.includes('copyleft')) {
    const licenses = lower.includes('agpl') ? ['AGPL-3.0', 'GPL-3.0', 'GPL-2.0'] : ['GPL-3.0', 'GPL-2.0', 'AGPL-3.0'];
    const scopeLine = targetRepo === '*' ? '' : `  input.repo == "${targetRepo}"\n`;
    const rego = `package guardian.policy.license_guard

import rego.v1

deny contains msg if {
${scopeLine}  some dep in input.dependencies
  dep.license in ${JSON.stringify(licenses)}
  msg := sprintf("Blocked %s-licensed package '%s' by policy", [dep.license, dep.name])
}`;
    return {
      name: `License Guard (${targetRepo === '*' ? 'All Repos' : targetRepo})`,
      naturalLanguage: text,
      targetRepo,
      ruleType: 'BLOCK_LICENSE',
      params: { licenses },
      rego
    };
  }

  // 2. Trust score threshold rule
  const scoreMatch = lower.match(/(?:trust\s*score|score)\s*(?:>=?|below|under|less\s+than|<)\s*(\d+)/);
  if (lower.includes('trust') || scoreMatch) {
    const threshold = scoreMatch ? parseInt(scoreMatch[1], 10) : 70;
    const scopeLine = targetRepo === '*' ? '' : `  input.repo == "${targetRepo}"\n`;
    const rego = `package guardian.policy.min_trust_score

import rego.v1

deny contains msg if {
${scopeLine}  some dep in input.dependencies
  dep.trustScore < ${threshold}
  msg := sprintf("Blocked '%s': trust score %d is below required %d", [dep.name, dep.trustScore, ${threshold}])
}`;
    return {
      name: `Minimum Trust Score >= ${threshold} (${targetRepo === '*' ? 'All Repos' : targetRepo})`,
      naturalLanguage: text,
      targetRepo,
      ruleType: 'MIN_TRUST_SCORE',
      params: { minTrustScore: threshold },
      rego
    };
  }

  // 3. Typosquatting rule
  if (lower.includes('typosquat') || lower.includes('impersonat')) {
    const scopeLine = targetRepo === '*' ? '' : `  input.repo == "${targetRepo}"\n`;
    const rego = `package guardian.policy.typosquat_guard

import rego.v1

deny contains msg if {
${scopeLine}  some dep in input.dependencies
  dep.isTyposquat == true
  msg := sprintf("Blocked suspected typosquatting package '%s'", [dep.name])
}`;
    return {
      name: `Typosquatting Guard (${targetRepo === '*' ? 'All Repos' : targetRepo})`,
      naturalLanguage: text,
      targetRepo,
      ruleType: 'BLOCK_TYPOSQUAT',
      params: { blockTyposquat: true },
      rego
    };
  }

  // 4. Install script / obfuscation rule
  if (lower.includes('install script') || lower.includes('postinstall') || lower.includes('obfuscat')) {
    const scopeLine = targetRepo === '*' ? '' : `  input.repo == "${targetRepo}"\n`;
    const rego = `package guardian.policy.behavior_guard

import rego.v1

deny contains msg if {
${scopeLine}  some dep in input.dependencies
  dep.hasNewInstallScript == true
  msg := sprintf("Blocked '%s': introduces lifecycle install script", [dep.name])
}`;
    return {
      name: `Behavior & Install Script Guard (${targetRepo === '*' ? 'All Repos' : targetRepo})`,
      naturalLanguage: text,
      targetRepo,
      ruleType: 'BLOCK_BEHAVIOR',
      params: { blockInstallScripts: true, blockObfuscation: true },
      rego
    };
  }

  // 5. Fallback: Reachable CVE block
  const scopeLine = targetRepo === '*' ? '' : `  input.repo == "${targetRepo}"\n`;
  const rego = `package guardian.policy.custom_rule

import rego.v1

# Compiled from: "${text}"
deny contains msg if {
${scopeLine}  some dep in input.dependencies
  dep.reachableCve == true
  msg := sprintf("Blocked '%s': reachable CVE detected", [dep.name])
}`;
  return {
    name: `Custom Guard (${targetRepo === '*' ? 'All Repos' : targetRepo})`,
    naturalLanguage: text,
    targetRepo,
    ruleType: 'BLOCK_REACHABLE_CVE',
    params: { blockReachableCve: true },
    rego
  };
}

function evaluatePolicyOnPr(policy, pr) {
  if (policy.targetRepo !== '*' && policy.targetRepo !== pr.repo) {
    return { matched: false, reasons: [] };
  }

  const reasons = [];
  for (const ch of pr.changes) {
    if (policy.ruleType === 'BLOCK_LICENSE') {
      if (policy.params.licenses.includes(ch.license)) {
        reasons.push(`Package "${ch.package}" uses ${ch.license} license (restricted in ${pr.repo})`);
      }
    } else if (policy.ruleType === 'MIN_TRUST_SCORE') {
      if (ch.trustScore < policy.params.minTrustScore) {
        reasons.push(`Package "${ch.package}" trust score ${ch.trustScore} < ${policy.params.minTrustScore}`);
      }
    } else if (policy.ruleType === 'BLOCK_TYPOSQUAT') {
      if (ch.isTyposquat) {
        reasons.push(`Package "${ch.package}" flagged as suspected typosquat`);
      }
    } else if (policy.ruleType === 'BLOCK_BEHAVIOR') {
      if (policy.params.blockInstallScripts && ch.hasNewInstallScript) {
        reasons.push(`Package "${ch.package}" introduces new install script`);
      }
      if (policy.params.blockObfuscation && ch.hasObfuscation) {
        reasons.push(`Package "${ch.package}" contains obfuscated code`);
      }
    } else if (policy.ruleType === 'BLOCK_REACHABLE_CVE') {
      if (ch.reachableCve) {
        reasons.push(`Package "${ch.package}" has a reachable CVE`);
      }
    }
  }

  return { matched: reasons.length > 0, reasons };
}

function simulatePolicyDryRun(policy) {
  const results = HISTORICAL_PRS.map(pr => {
    const evalRes = evaluatePolicyOnPr(policy, pr);
    return {
      prNumber: pr.prNumber,
      repo: pr.repo,
      author: pr.author,
      title: pr.title,
      timestamp: pr.timestamp,
      wouldBlock: evalRes.matched,
      reasons: evalRes.reasons
    };
  });

  const blockedCount = results.filter(r => r.wouldBlock).length;
  return {
    policyName: policy.name,
    windowDays: 30,
    totalPrsReplayed: results.length,
    wouldBlockCount: blockedCount,
    wouldAllowCount: results.length - blockedCount,
    breakageRatePct: Math.round((blockedCount / results.length) * 100),
    results
  };
}

module.exports = {
  DEFAULT_POLICIES,
  compileNaturalLanguageToRego,
  evaluatePolicyOnPr,
  simulatePolicyDryRun
};
