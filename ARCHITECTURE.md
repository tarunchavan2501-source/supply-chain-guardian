# Supply Chain Guardian — System Architecture & Hackathon Design Doc

## 1. Problem Statement & Proposed Solution
Modern software relies on 70–90% open-source dependencies, making CI/CD pipelines prime targets for typosquatting, malicious maintainer takeovers (e.g., `xz-utils`), and copyleft license leaks. Existing scanners flood developers with unreachable CVE alerts and lack plain-English remediation or tamper-proof audit trails.

**Supply Chain Guardian** is an AI-powered dependency risk detection and policy enforcement platform that:
- Filters CVEs via **Reachability-Aware Triage** (call-graph verification).
- Translates **Natural Language into OPA/Rego** policies with **30-Day Dry-Run Simulation**.
- Detects **vN -> vN+1 Behavioral Diffs** (new install scripts, network exfiltration, obfuscation).
- Maps **Blast Radius** across repos/teams and sweeps stored **CycloneDX 1.5 SBOMs** on live threat feeds.
- Signs every gate decision with **Ed25519 SLSA-style Attestations** and protects AI explainers with a **Prompt-Injection Shield**.

## 2. System Design Flow
```mermaid
flowchart LR
    PR["Developer PR / Package Update"] --> Shield["Prompt-Injection Shield"]
    PR --> Gate["PR & CI Gate Pipeline"]
    Gate --> Reach["Reachability-Aware Triage"]
    Gate --> Diff["Behavioral Diff (vN vs vN+1)"]
    Gate --> Trust["Trust Score (0-100)"]
    Gate --> Policy["OPA/Rego Policy Engine"]
    Policy --> Verdict{"ALLOW / BLOCK"}
    Verdict -->|BLOCK| Explainer["Plain-English AI Explainer + Auto-Fix PR"]
    Verdict --> Attest["Ed25519 Signed Attestation (SLSA/Rekor)"]
    Gate --> SBOM["CycloneDX 1.5 SBOM Store"]
    Threat["Live Threat Feed"] --> SBOM
    SBOM --> Blast["Blast Radius Graph"]
```

## 3. Design Patterns & Justification (30% Rubric Focus)
| Pattern | Where Used | Justification |
| :--- | :--- | :--- |
| **Chain of Responsibility** | `prGateEngine.js` | Sequential security checks (Prompt Shield -> Trust Score -> Reachability -> OPA Policy -> Attestation) where each handler enriches the verdict or short-circuits on critical blocks. |
| **Strategy Pattern** | `policyEngine.js` | Encapsulates interchangeable rule evaluators (`BLOCK_LICENSE`, `MIN_TRUST_SCORE`, `BLOCK_TYPOSQUAT`, `BLOCK_BEHAVIOR`, `BLOCK_REACHABLE_CVE`) behind a uniform `evaluatePolicyOnPr()` interface. |
| **Observer / Pub-Sub Pattern** | `threatFeedEngine.js` | When a new CVE/advisory arrives, the Threat Feed notifies and sweeps all stored CycloneDX SBOMs instantaneously without requiring new CI builds. |
| **Adapter / Sanitizer Pattern** | `promptShieldEngine.js` | Isolates untrusted third-party package READMEs into `<untrusted_package_data>` envelopes, stripping prompt-injection overrides before LLM consumption. |
| **Factory & Envelope Pattern** | `sbomEngine.js`, `attestationEngine.js` | Produces standardized CycloneDX 1.5 SBOMs and cryptographically signed in-toto/SLSA Ed25519 attestation statements. |

## 4. Technology Stack, Security & Scalability
- **Frontend**: React 19, Vite, Lucide Icons
- **Backend**: Node.js, Express, `node:crypto` (Ed25519)
- **Standards**: CycloneDX 1.5, OPA/Rego v1, in-toto Statement v1 / SLSA-style provenance, SOC 2 / ISO 27001 / NIST SSDF
- **Security**: Ed25519 non-repudiation for gate decisions; Prompt-Injection Shield against untrusted package metadata.
- **Scalability**: Stateless PR gate evaluation + indexed CycloneDX SBOM store enables O(N) zero-build threat sweeps across thousands of repositories.
