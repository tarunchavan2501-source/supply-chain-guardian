// Package Trust Score (0-100) Engine
// Evaluates maintainer changes, release cadence, install scripts,
// typosquatting similarity, repo activity, and past incidents.

const { PACKAGE_CATALOG } = require('../data/demoData');

const TOP_PACKAGES = [
  'lodash', 'express', 'react', 'axios', 'jsonwebtoken', 'chalk', 'commander',
  'moment', 'uuid', 'minimist', 'tar', 'stripe', 'dotenv', 'debug', 'tslib'
];

function levenshtein(a, b) {
  const m = a.length;
  const n = b.length;
  const dp = Array.from({ length: m + 1 }, () => new Array(n + 1).fill(0));
  for (let i = 0; i <= m; i++) dp[i][0] = i;
  for (let j = 0; j <= n; j++) dp[0][j] = j;
  for (let i = 1; i <= m; i++) {
    for (let j = 1; j <= n; j++) {
      dp[i][j] = a[i - 1] === b[j - 1]
        ? dp[i - 1][j - 1]
        : 1 + Math.min(dp[i - 1][j], dp[i][j - 1], dp[i - 1][j - 1]);
    }
  }
  return dp[m][n];
}

function detectTyposquatting(packageName) {
  const lower = packageName.toLowerCase();
  if (TOP_PACKAGES.includes(lower)) {
    return { isSuspectedTyposquat: false, similarTo: null, distance: 0 };
  }
  for (const popular of TOP_PACKAGES) {
    const dist = levenshtein(lower, popular);
    if (dist > 0 && dist <= 2 && Math.abs(lower.length - popular.length) <= 2) {
      return { isSuspectedTyposquat: true, similarTo: popular, distance: dist };
    }
  }
  return { isSuspectedTyposquat: false, similarTo: null, distance: null };
}

function computeTrustScore(packageName) {
  const meta = PACKAGE_CATALOG[packageName] || {
    maintainersCount: 1,
    maintainerChangedRecently: false,
    releaseFrequencyDays: 90,
    hasInstallScripts: false,
    repoStars: 50,
    lastCommitDaysAgo: 60,
    pastIncidents: 0
  };

  const typosquat = detectTyposquatting(packageName);

  // Signal breakdown (max 100)
  const maintainerScore = meta.maintainerChangedRecently
    ? 6
    : Math.min(20, 8 + meta.maintainersCount * 2);

  const releaseScore = meta.releaseFrequencyDays < 3
    ? 5 // suspiciously rapid releases
    : meta.releaseFrequencyDays > 365
      ? 10 // stale or sudden revival
      : 15;

  const installScriptScore = meta.hasInstallScripts ? 0 : 20;
  const typosquatScore = typosquat.isSuspectedTyposquat ? 0 : 15;

  const activityScore = meta.repoStars >= 5000 && meta.lastCommitDaysAgo <= 60
    ? 15
    : meta.repoStars >= 500
      ? 11
      : meta.repoStars >= 20
        ? 6
        : 2;

  const incidentScore = Math.max(0, 15 - meta.pastIncidents * 5);

  const totalScore = Math.max(
    0,
    Math.min(100, maintainerScore + releaseScore + installScriptScore + typosquatScore + activityScore + incidentScore)
  );

  const tier = totalScore >= 80 ? 'TRUSTED' : totalScore >= 55 ? 'MODERATE' : 'HIGH_RISK';

  return {
    packageName,
    score: totalScore,
    tier,
    typosquat,
    signals: [
      { name: 'Maintainer Stability', score: maintainerScore, max: 20, detail: meta.maintainerChangedRecently ? 'Recent maintainer handoff detected' : `${meta.maintainersCount} established maintainers` },
      { name: 'Release Cadence', score: releaseScore, max: 15, detail: `Avg ${meta.releaseFrequencyDays} days between releases` },
      { name: 'Install Scripts', score: installScriptScore, max: 20, detail: meta.hasInstallScripts ? 'Contains pre/postinstall hooks' : 'No lifecycle install scripts' },
      { name: 'Typosquatting Check', score: typosquatScore, max: 15, detail: typosquat.isSuspectedTyposquat ? `Edit distance ${typosquat.distance} from "${typosquat.similarTo}"` : 'No close match to top packages' },
      { name: 'Repository Activity', score: activityScore, max: 15, detail: `${meta.repoStars.toLocaleString()} stars, last commit ${meta.lastCommitDaysAgo}d ago` },
      { name: 'Incident History', score: incidentScore, max: 15, detail: `${meta.pastIncidents} past security incident(s)` }
    ]
  };
}

module.exports = { computeTrustScore, detectTyposquatting };
