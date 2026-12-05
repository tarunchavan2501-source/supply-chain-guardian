# AegisChain — Enterprise Supply Chain Security

live running site-https://aesthetic-chebakia-3ddc39.netlify.app
**AegisChain** (`supply-chain-guardian`) is a software supply chain security platform that evaluates third-party `npm` dependencies before they enter your codebase, filters out unreachable CVE noise, compiles plain-English security rules into OPA/Rego policies, and signs every gate decision with Ed25519 attestations.

---

## Key Features

- **1. Check a Package (PR & CI Gate):**
  - Evaluates package additions and updates (`ALLOW` / `BLOCK`), computes a `0–100` Trust Score, and explains risks in plain English (with **English / Hinglish** toggle, **Light / Dark** theme, and **Laptop / Phone** preview).
  - Supports live `npm` package inspection (`/api/npm/inspect/:name`) alongside built-in attack simulations (typosquatting like `lodahs`, backdoor updates like `event-stream-helper`, and restricted licenses like `GPL-3.0`).
- **2. My Apps (Reachability-Aware Triage & SBOMs):**
  - Monitors repositories (`payments-service`, `auth-gateway`, `admin-portal`, or newly added apps) and suppresses false-alarm CVEs when the vulnerable function is never called in your code.
  - Generates **CycloneDX 1.5 SBOMs** (`/api/sbom/:repoId`) for every tracked app.
- **3. Rules & Updates (Plain-English Policy Engine + Behavioral Diff):**
  - Translates natural-language rules (e.g., *"Block any GPL package in the payments service"*) into **OPA/Rego** policies and runs a **30-day dry-run simulation** before activation.
  - Compares package versions (`vN` vs `vN+1`) to flag new install scripts, obfuscation, or unexpected network behavior.
- **4. Impact & Audit (Blast Radius, Zero-Day Sweep & Attestations):**
  - Maps **Blast Radius** across repositories and teams when a dependency is compromised.
  - Runs zero-build **Threat Feed Sweeps** against stored SBOMs when a new zero-day advisory arrives.
  - Signs gate verdicts with **Ed25519** in-toto/SLSA-style attestations and exports JSON audit reports (`/api/compliance`).

---

## Architecture & Design Patterns

See [`ARCHITECTURE.md`](./ARCHITECTURE.md) for the full system diagram and pattern breakdown:

| Pattern | Module | Role |
| --- | --- | --- |
| **Chain of Responsibility** | `server/engines/prGateEngine.js` | Sequential gate pipeline (Prompt Shield → Trust Score → Reachability → OPA Policy → Attestation) |
| **Strategy** | `server/engines/policyEngine.js` | Interchangeable rule evaluators (`BLOCK_LICENSE`, `MIN_TRUST_SCORE`, `BLOCK_TYPOSQUAT`, `BLOCK_BEHAVIOR`, `BLOCK_REACHABLE_CVE`) |
| **Observer / Pub-Sub** | `server/engines/threatFeedEngine.js` | Sweeps stored CycloneDX SBOMs when new advisories arrive without requiring CI rebuilds |
| **Adapter / Sanitizer** | `server/engines/promptShieldEngine.js` | Isolates untrusted package metadata before LLM/explainer consumption |
| **Factory & Envelope** | `server/engines/sbomEngine.js`, `server/engines/attestationEngine.js` | Produces CycloneDX 1.5 SBOMs and Ed25519-signed attestation statements |

---

## Tech Stack

- **Frontend:** React 19, Vite 8, Lucide Icons (`http://localhost:5173`)
- **Backend:** Node.js, Express 5, `node:crypto` Ed25519 (`http://localhost:4000`)

---

## Getting Started

### Prerequisites
- **Node.js** (v18+ recommended)

### Install & Run

```bash
# 1. Install dependencies
npm install

# 2. Start both the Express API (:4000) and Vite frontend (:5173)
npm run dev
```

Open **http://localhost:5173** in your browser.

### Available Scripts

| Command | Description |
| --- | --- |
| `npm run dev` | Starts both `server/index.js` (`:4000`) and `vite` (`:5173`) concurrently |
| `npm run server` | Starts only the Express backend API |
| `npm run client` | Starts only the Vite frontend dev server |
| `npm run build` | Builds the production frontend bundle into `dist/` |
