import React, { useState } from 'react';
import {
  ShieldAlert, ShieldCheck, FileCode2, Sparkles, GitPullRequest,
  Lock, CheckCircle2, XCircle, AlertTriangle
} from 'lucide-react';

const PRESET_PRS = [
  {
    label: 'GPL in Payments (fast-gpl-tokenizer)',
    repo: 'payments-service',
    actor: 'maya.patel',
    packageName: 'fast-gpl-tokenizer',
    version: '1.2.0',
    license: 'GPL-3.0',
    hasNewInstallScript: false,
    hasObfuscation: false
  },
  {
    label: 'Typosquatting (lodahs@4.17.21)',
    repo: 'auth-gateway',
    actor: 'sam.rivera',
    packageName: 'lodahs',
    version: '4.17.21',
    license: 'MIT',
    hasNewInstallScript: true,
    hasObfuscation: false
  },
  {
    label: 'Backdoor Update (event-stream-helper@2.1.1)',
    repo: 'admin-portal',
    actor: 'dependabot[bot]',
    packageName: 'event-stream-helper',
    version: '2.1.1',
    license: 'MIT',
    hasNewInstallScript: true,
    hasObfuscation: true
  },
  {
    label: 'Safe Bump (stripe@14.12.0)',
    repo: 'payments-service',
    actor: 'alex.chen',
    packageName: 'stripe',
    version: '14.12.0',
    license: 'MIT',
    hasNewInstallScript: false,
    hasObfuscation: false
  }
];

export default function OverviewAndPrGate({ dashboard, onAttestationCreated, lang = 'en' }) {
  const [selectedSbom, setSelectedSbom] = useState(null);
  const [prForm, setPrForm] = useState(PRESET_PRS[0]);
  const [prResult, setPrResult] = useState(null);
  const [loadingPr, setLoadingPr] = useState(false);
  const [autoFixOpened, setAutoFixOpened] = useState(false);
  const [liveNpmInfo, setLiveNpmInfo] = useState(null);
  const [loadingNpm, setLoadingNpm] = useState(false);

  async function fetchLiveNpmPackage() {
    if (!prForm.packageName) return;
    setLoadingNpm(true);
    try {
      const res = await fetch(`/api/npm/inspect/${encodeURIComponent(prForm.packageName)}`);
      const data = await res.json();
      setLiveNpmInfo(data);
      if (data.version) {
        setPrForm(prev => ({
          ...prev,
          version: data.version,
          license: data.license || prev.license,
          hasNewInstallScript: Boolean(data.hasInstallScript)
        }));
      }
    } finally {
      setLoadingNpm(false);
    }
  }

  async function viewSbom(repoId) {
    const res = await fetch(`/api/sbom/${repoId}`);
    const data = await res.json();
    setSelectedSbom(data);
  }

  async function runPrGate(e) {
    if (e) e.preventDefault();
    setLoadingPr(true);
    setAutoFixOpened(false);
    try {
      const res = await fetch('/api/pr-gate/evaluate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(prForm)
      });
      const data = await res.json();
      setPrResult(data);
      if (onAttestationCreated) onAttestationCreated();
    } finally {
      setLoadingPr(false);
    }
  }

  if (!dashboard) return null;
  const { metrics, repos } = dashboard;

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">Supply Chain Overview & PR Gate</h1>
          <p className="page-sub">
            Plain-English security gate: stops fake packages, hidden backdoors, and risky licenses before code reaches production.
          </p>
        </div>
      </div>

      {/* Real-Life Analogies — Easy to Understand */}
      <div className="kpi-grid" style={{ marginBottom: 18 }}>
        <div className="card" style={{ borderLeft: '3px solid var(--accent)' }}>
          <div className="kpi-label">1. Reachability (No Alert Fatigue)</div>
          <div style={{ fontWeight: 600, fontSize: '0.9rem', margin: '6px 0 4px' }}>
            "Don't recall cars for a sunroof leak if they have no sunroof."
          </div>
          <div className="kpi-hint">
            We check if your code actually calls the buggy function — cutting {metrics.noiseReductionPct}% of false alarms.
          </div>
        </div>
        <div className="card" style={{ borderLeft: '3px solid var(--danger)' }}>
          <div className="kpi-label">2. Behavioral Diff (XZ-Backdoor Defense)</div>
          <div style={{ fontWeight: 600, fontSize: '0.9rem', margin: '6px 0 4px' }}>
            "Catch a mechanic slipping a tracker in during an oil change."
          </div>
          <div className="kpi-hint">
            Compares vN vs vN+1 to spot new network calls, install scripts, or secret theft.
          </div>
        </div>
        <div className="card" style={{ borderLeft: '3px solid var(--success)' }}>
          <div className="kpi-label">3. Typosquatting & Auto-Fix</div>
          <div style={{ fontWeight: 600, fontSize: '0.9rem', margin: '6px 0 4px' }}>
            "Like warning you before you visit goggle.com instead of google.com."
          </div>
          <div className="kpi-hint">
            Blocks lookalike packages (e.g. <code>lodahs</code>) and opens a 1-click safe PR.
          </div>
        </div>
      </div>

      {/* KPI Row */}
      <div className="kpi-grid">
        <div className="card">
          <div className="kpi-label">Protected Repositories</div>
          <div className="kpi-value">{metrics.totalRepos}</div>
          <div className="kpi-hint">CycloneDX 1.5 SBOMs indexed</div>
        </div>
        <div className="card">
          <div className="kpi-label">Reachability Noise Cut</div>
          <div className="kpi-value" style={{ color: '#34d399' }}>{metrics.noiseReductionPct}%</div>
          <div className="kpi-hint">
            {metrics.reachableCves} reachable of {metrics.totalCves} total CVEs
          </div>
        </div>
        <div className="card">
          <div className="kpi-label">Active OPA/Rego Policies</div>
          <div className="kpi-value" style={{ color: '#38bdf8' }}>{metrics.activePolicies}</div>
          <div className="kpi-hint">Enforced on every PR & build</div>
        </div>
        <div className="card">
          <div className="kpi-label">Signed Attestations</div>
          <div className="kpi-value" style={{ color: '#a78bfa' }}>{metrics.signedAttestations}</div>
          <div className="kpi-hint">Ed25519 SLSA-style provenance</div>
        </div>
      </div>

      {/* Repository Risk Table */}
      <div className="card" style={{ marginBottom: 18 }}>
        <h3 className="card-title">
          <ShieldAlert size={18} color="#38bdf8" /> Repository Risk Posture & SBOMs
        </h3>
        <div className="table-wrap">
        <table className="table">
          <thead>
            <tr>
              <th>Repository</th>
              <th>Team</th>
              <th>Criticality</th>
              <th>Deps</th>
              <th>Reachable / Total CVEs</th>
              <th>Avg Trust</th>
              <th>Risk Score</th>
              <th>SBOM</th>
            </tr>
          </thead>
          <tbody>
            {repos.map(r => (
              <tr key={r.id}>
                <td>
                  <strong>{r.name}</strong>
                  <div style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>{r.language}</div>
                </td>
                <td>{r.team}</td>
                <td>
                  <span className={`badge ${r.criticality === 'CRITICAL' ? 'badge-danger' : r.criticality === 'HIGH' ? 'badge-warn' : 'badge-accent'}`}>
                    {r.criticality}
                  </span>
                </td>
                <td>{r.dependencyCount}</td>
                <td>
                  <span className={r.reachableCves > 0 ? 'badge badge-danger' : 'badge badge-success'}>
                    {r.reachableCves} reachable
                  </span>{' '}
                  <span style={{ fontSize: '0.76rem', color: 'var(--text-muted)' }}>({r.suppressedCves} suppressed)</span>
                </td>
                <td>{r.avgTrustScore}/100</td>
                <td>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                    <strong style={{ color: r.riskScore >= 60 ? '#fb7185' : r.riskScore >= 30 ? '#fbbf24' : '#34d399' }}>
                      {r.riskScore}
                    </strong>
                    <div className="progress-track" style={{ width: 64 }}>
                      <div
                        className="progress-fill"
                        style={{
                          width: `${r.riskScore}%`,
                          background: r.riskScore >= 60 ? '#f43f5e' : r.riskScore >= 30 ? '#f59e0b' : '#10b981'
                        }}
                      />
                    </div>
                  </div>
                </td>
                <td>
                  <button className="btn" onClick={() => viewSbom(r.id)}>
                    <FileCode2 size={14} /> CycloneDX
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        </div>
      </div>

      {/* CycloneDX SBOM Viewer */}
      {selectedSbom && (
        <div className="card" style={{ marginBottom: 18, borderColor: 'rgba(56, 189, 248, 0.4)' }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 10 }}>
            <h3 className="card-title" style={{ margin: 0 }}>
              <FileCode2 size={18} color="#38bdf8" /> CycloneDX {selectedSbom.specVersion} SBOM — {selectedSbom.metadata.component.name}
            </h3>
            <button className="btn" onClick={() => setSelectedSbom(null)}>Close</button>
          </div>
          <pre className="code-block" style={{ maxHeight: 260 }}>
            {JSON.stringify(selectedSbom, null, 2)}
          </pre>
        </div>
      )}

      {/* PR & CI Gate Simulator */}
      <div className="card">
        <h3 className="card-title">
          <GitPullRequest size={18} color="#a78bfa" /> Interactive PR & CI Gate (with AI Explainer, Prompt Shield & Auto-Fix PR)
        </h3>
        <div className="pill-list" style={{ marginBottom: 14 }}>
          {PRESET_PRS.map((preset, idx) => (
            <button
              key={idx}
              className={`btn ${prForm.packageName === preset.packageName && prForm.repo === preset.repo ? 'btn-primary' : ''}`}
              onClick={() => setPrForm(preset)}
            >
              {preset.label}
            </button>
          ))}
        </div>

        <form onSubmit={runPrGate} className="grid-2" style={{ marginBottom: 14 }}>
          <div>
            <label style={{ fontSize: '0.78rem', color: 'var(--text-muted)' }}>Target Repository</label>
            <select
              className="select"
              value={prForm.repo}
              onChange={e => setPrForm({ ...prForm, repo: e.target.value })}
            >
              {repos.map(r => (
                <option key={r.id} value={r.id}>{r.name}</option>
              ))}
            </select>
          </div>
          <div style={{ display: 'grid', gridTemplateColumns: '1fr 110px 110px', gap: 8 }}>
            <div>
              <label style={{ fontSize: '0.78rem', color: 'var(--text-muted)' }}>Package</label>
              <input
                className="input"
                value={prForm.packageName}
                onChange={e => setPrForm({ ...prForm, packageName: e.target.value })}
              />
            </div>
            <div>
              <label style={{ fontSize: '0.78rem', color: 'var(--text-muted)' }}>Version</label>
              <input
                className="input"
                value={prForm.version}
                onChange={e => setPrForm({ ...prForm, version: e.target.value })}
              />
            </div>
            <div>
              <label style={{ fontSize: '0.78rem', color: 'var(--text-muted)' }}>License</label>
              <input
                className="input"
                value={prForm.license}
                onChange={e => setPrForm({ ...prForm, license: e.target.value })}
              />
            </div>
          </div>
          <div style={{ gridColumn: '1 / -1', display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 10 }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
              <button type="button" className="btn" onClick={fetchLiveNpmPackage} disabled={loadingNpm}>
                {loadingNpm ? 'Fetching npmjs.org...' : 'Fetch Live Metadata from npmjs.org'}
              </button>
              {liveNpmInfo && (
                <span style={{ fontSize: '0.78rem', color: 'var(--text-muted)' }}>
                  Live ({liveNpmInfo.source}): <strong>{liveNpmInfo.name}@{liveNpmInfo.version}</strong> · {liveNpmInfo.license} · {liveNpmInfo.maintainersCount} maintainer(s)
                </span>
              )}
            </div>
            <button type="submit" className="btn btn-primary" disabled={loadingPr}>
              <ShieldCheck size={16} /> {loadingPr ? 'Evaluating PR...' : 'Run Guardian PR Gate'}
            </button>
          </div>
        </form>

        {prResult && (
          <div style={{ borderTop: '1px solid var(--border)', paddingTop: 16, display: 'grid', gap: 14 }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 10 }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                {prResult.decision === 'BLOCK' ? (
                  <span className="badge badge-danger" style={{ fontSize: '0.88rem', padding: '5px 12px' }}>
                    <XCircle size={15} /> PR BLOCKED (#{prResult.prNumber})
                  </span>
                ) : (
                  <span className="badge badge-success" style={{ fontSize: '0.88rem', padding: '5px 12px' }}>
                    <CheckCircle2 size={15} /> PR ALLOWED (#{prResult.prNumber})
                  </span>
                )}
                <span className="badge badge-purple">
                  <Lock size={13} /> Signed Attestation: {prResult.attestation.id} (Rekor #{prResult.attestation.rekorLogIndex})
                </span>
              </div>
              {prResult.promptShield.injectionDetected && (
                <span className="badge badge-warn">
                  <AlertTriangle size={13} /> Prompt-Injection Shield Stripped {prResult.promptShield.threatsStripped.length} Payload(s)
                </span>
              )}
            </div>

            {/* Plain-English / Hinglish AI Explainer */}
            <div className="card" style={{ background: 'var(--bg-subtle)' }}>
              <h4 style={{ margin: '0 0 8px', display: 'flex', alignItems: 'center', gap: 7, color: '#38bdf8' }}>
                <Sparkles size={16} /> AI Explainer ({lang === 'hinglish' ? 'Hinglish — Junior Dev Friendly' : 'Plain English'})
              </h4>
              <p style={{ margin: '0 0 8px', fontWeight: 600 }}>
                {(prResult.explanations?.[lang] || prResult.explanation).headline}
              </p>
              <div style={{ display: 'grid', gap: 6, fontSize: '0.85rem', color: 'var(--text-secondary)' }}>
                <div><strong>What is the risk:</strong> {(prResult.explanations?.[lang] || prResult.explanation).whatIsTheRisk}</div>
                <div><strong>Why it matters here:</strong> {(prResult.explanations?.[lang] || prResult.explanation).whyItMattersHere}</div>
                <div><strong>How to fix:</strong> {(prResult.explanations?.[lang] || prResult.explanation).howToFix}</div>
              </div>
            </div>

            {/* One-Click Auto-Fix PR */}
            {prResult.autoFixPr && (
              <div className="card" style={{ background: 'var(--bg-subtle)', borderColor: 'rgba(16, 185, 129, 0.3)' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 10 }}>
                  <h4 style={{ margin: 0, color: '#34d399', display: 'flex', alignItems: 'center', gap: 7 }}>
                    <GitPullRequest size={16} /> One-Click Auto-Fix PR Ready
                  </h4>
                  <button
                    className="btn btn-success"
                    onClick={() => setAutoFixOpened(true)}
                  >
                    {autoFixOpened ? 'Auto-Fix PR #492 Opened' : 'Create Auto-Fix PR'}
                  </button>
                </div>
                <div style={{ fontSize: '0.82rem', color: 'var(--text-muted)', marginBottom: 8 }}>
                  Branch: <code>{prResult.autoFixPr.branch}</code> · Tests: <span style={{ color: '#34d399' }}>{prResult.autoFixPr.testSummary.testsPassed} passed</span> ({prResult.autoFixPr.testSummary.durationMs}ms)
                </div>
                <pre className="code-block">{prResult.autoFixPr.diff}</pre>
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
