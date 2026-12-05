// Live Threat Feed Watch Engine
// Instantly re-scans all stored CycloneDX SBOMs when a new CVE or malicious
// package is announced, alerting only affected repos without needing a new build.

const { REPOS } = require('../data/demoData');
const { generateCycloneDxSbom } = require('./sbomEngine');
const { isVersionAffected } = require('./reachabilityEngine');

const THREAT_ADVISORIES = [
  {
    id: 'ADV-2026-9901',
    package: 'ua-parser-js',
    affectedRange: '<0.7.29',
    severity: 'CRITICAL',
    title: 'Zero-Day Compromised Release (Cryptominer & Credential Stealer)',
    publishedAt: '2026-12-05T18:15:00Z',
    source: 'Guardian Threat Intel Feed'
  },
  {
    id: 'ADV-2026-9902',
    package: 'event-stream-helper',
    affectedRange: '<2.1.2',
    severity: 'CRITICAL',
    title: 'Malicious Maintainer Takeover & CI Secret Exfiltration',
    publishedAt: '2026-12-05T18:18:00Z',
    source: 'OSV / NPM Security Advisory'
  },
  {
    id: 'ADV-2026-9903',
    package: 'axios',
    affectedRange: '<1.6.0',
    severity: 'HIGH',
    title: 'Cross-Origin Credential Header Leakage',
    publishedAt: '2026-12-05T18:19:00Z',
    source: 'NVD Live Feed'
  }
];

function rescanAllSbomsForAdvisory(advisoryIdOrCustom) {
  const advisory = typeof advisoryIdOrCustom === 'string'
    ? THREAT_ADVISORIES.find(a => a.id === advisoryIdOrCustom) || THREAT_ADVISORIES[0]
    : advisoryIdOrCustom;

  const storedSboms = REPOS.map(r => ({ repo: r, sbom: generateCycloneDxSbom(r) }));
  const affectedRepos = [];

  for (const { repo, sbom } of storedSboms) {
    const matchedComponent = sbom.components.find(
      c => c.name === advisory.package && isVersionAffected(c.version, advisory.affectedRange)
    );
    if (matchedComponent) {
      affectedRepos.push({
        repo: repo.name,
        team: repo.team,
        criticality: repo.criticality,
        sbomSerial: sbom.serialNumber,
        matchedPackage: matchedComponent.name,
        installedVersion: matchedComponent.version,
        scope: matchedComponent.scope
      });
    }
  }

  return {
    advisory,
    scannedSbomsCount: storedSboms.length,
    affectedCount: affectedRepos.length,
    unaffectedCount: storedSboms.length - affectedRepos.length,
    affectedRepos,
    scannedAt: new Date().toISOString()
  };
}

module.exports = {
  THREAT_ADVISORIES,
  rescanAllSbomsForAdvisory
};
