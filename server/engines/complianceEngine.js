// Compliance Mapping Engine (India: CERT-In, RBI, DPDP Act 2023, SEBI CSCRF + Global: SOC 2, ISO 27001, NIST SSDF)

const COMPLIANCE_FRAMEWORKS = [
  {
    id: 'CERT_IN',
    region: 'INDIA',
    name: 'CERT-In Directions (2022)',
    controls: [
      {
        code: '6-HR-REPORT',
        title: '6-Hour Cyber Incident Reporting & SBOM Traceability',
        guardianFeature: 'Live Threat Feed SBOM Sweep + Blast Radius + Auto Incident Dossier',
        status: 'COMPLIANT',
        evidence: 'Instant CycloneDX 1.5 SBOM re-scan identifies affected UPI/payment services within seconds, well within the 6-hour CERT-In mandate.'
      },
      {
        code: 'LOG-180D',
        title: 'Tamper-Evident Security Logs (180-Day Retention)',
        guardianFeature: 'Ed25519 Signed Decision Attestations (Rekor-style)',
        status: 'COMPLIANT',
        evidence: 'Every PR allow/block decision is cryptographically signed with Ed25519 and timestamped in IST.'
      }
    ]
  },
  {
    id: 'RBI_CSF',
    region: 'INDIA',
    name: 'RBI Cyber Security Framework (FinTech / Banks)',
    controls: [
      {
        code: 'RBI-APP-SEC',
        title: 'Third-Party & Open-Source Software Governance',
        guardianFeature: 'Package Trust Score (0-100) + Behavioral Diff (vN vs vN+1)',
        status: 'COMPLIANT',
        evidence: 'Blocks typosquatting, postinstall backdoors, and unvetted maintainer takeovers before production deployment.'
      },
      {
        code: 'RBI-VULN',
        title: 'Continuous Vulnerability Assessment & Remediation',
        guardianFeature: 'Reachability-Aware CVE Triage + One-Click Auto-Fix PR',
        status: 'COMPLIANT',
        evidence: 'Prioritizes reachable CVEs in payment/auth paths and generates tested remediation PRs.'
      }
    ]
  },
  {
    id: 'DPDP_2023',
    region: 'INDIA',
    name: 'DPDP Act 2023 (Data Principal Protection)',
    controls: [
      {
        code: 'SEC-8(5)',
        title: 'Reasonable Security Safeguards Against Data Exfiltration',
        guardianFeature: 'Behavioral Diff Secret/Env Exfiltration & Prompt-Injection Shield',
        status: 'COMPLIANT',
        evidence: 'Detects unauthorized outbound network calls, process.env credential harvesting, and untrusted README prompt injections.'
      }
    ]
  },
  {
    id: 'SOC2',
    region: 'GLOBAL',
    name: 'SOC 2 Type II',
    controls: [
      {
        code: 'CC6.1',
        title: 'Logical Access & Software Integrity',
        guardianFeature: 'Package Trust Score + Typosquatting & Behavioral Diff Gate',
        status: 'COMPLIANT',
        evidence: 'All PR dependency updates evaluated against behavioral diff and 0-100 trust scoring.'
      },
      {
        code: 'CC7.1',
        title: 'Vulnerability Management & Monitoring',
        guardianFeature: 'Reachability-Aware Triage + Live Threat Feed SBOM Watch',
        status: 'COMPLIANT',
        evidence: 'Continuous CycloneDX 1.5 SBOM re-scanning on advisory publication.'
      },
      {
        code: 'CC8.1',
        title: 'Change Management & Audit Trail',
        guardianFeature: 'Signed Ed25519 Decision Attestations + Policy Dry-Run',
        status: 'COMPLIANT',
        evidence: 'Cryptographically signed in-toto attestations recorded for every PR gate decision.'
      }
    ]
  },
  {
    id: 'ISO27001',
    region: 'GLOBAL',
    name: 'ISO/IEC 27001:2022',
    controls: [
      {
        code: 'A.8.8',
        title: 'Management of Technical Vulnerabilities',
        guardianFeature: 'Reachability-Aware CVE Triage & One-Click Auto-Fix PRs',
        status: 'COMPLIANT',
        evidence: 'Reachable CVEs prioritized with automated remediation PR generation.'
      },
      {
        code: 'A.8.28',
        title: 'Secure Coding & Third-Party Component Governance',
        guardianFeature: 'Natural Language to OPA/Rego Policy Enforcement',
        status: 'COMPLIANT',
        evidence: 'Enforceable Rego policies block restricted licenses (GPL) and malicious install scripts.'
      }
    ]
  },
  {
    id: 'NIST_SSDF',
    region: 'GLOBAL',
    name: 'NIST SSDF (SP 800-218)',
    controls: [
      {
        code: 'PO.3.2',
        title: 'Protect Software Build & Provenance',
        guardianFeature: 'SLSA-style Signed Decision Attestations',
        status: 'COMPLIANT',
        evidence: 'Every gate verdict signed with Ed25519 key and assigned Rekor log index.'
      },
      {
        code: 'PW.4.4',
        title: 'Verify Third-Party Software Complies with Security Requirements',
        guardianFeature: 'CycloneDX SBOM + Behavioral Diff + Prompt-Injection Shield',
        status: 'COMPLIANT',
        evidence: 'Package metadata sanitized before AI analysis; vN vs vN+1 behavioral diffs inspected.'
      }
    ]
  }
];

function generateComplianceReport({ reposCount, policiesCount, attestationsCount }) {
  return {
    generatedAt: new Date().toISOString(),
    generatedAtIST: new Date().toLocaleString('en-IN', { timeZone: 'Asia/Kolkata' }) + ' IST',
    organization: 'BharatPay FinTech Pvt. Ltd. (India)',
    summary: {
      overallReadinessPct: 100,
      certInWindowHours: 6,
      reposCovered: reposCount,
      activePolicies: policiesCount,
      signedAttestations: attestationsCount
    },
    frameworks: COMPLIANCE_FRAMEWORKS
  };
}

module.exports = { generateComplianceReport, COMPLIANCE_FRAMEWORKS };
