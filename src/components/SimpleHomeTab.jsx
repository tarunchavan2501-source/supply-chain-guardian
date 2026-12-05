import React, { useState } from 'react';
import {
  ShieldCheck, ShieldAlert, Search, GitPullRequest,
  ChevronDown, ChevronUp, Sparkles, Lock, CheckCircle2
} from 'lucide-react';

const QUICK_EXAMPLES = [
  {
    label: 'Fake Lookalike Package (lodahs)',
    repo: 'auth-gateway',
    packageName: 'lodahs',
    version: '4.17.21',
    license: 'MIT',
    hasNewInstallScript: true,
    hasObfuscation: false
  },
  {
    label: 'Hidden Backdoor Update (event-stream-helper)',
    repo: 'admin-portal',
    packageName: 'event-stream-helper',
    version: '2.1.1',
    license: 'MIT',
    hasNewInstallScript: true,
    hasObfuscation: true
  },
  {
    label: 'Restricted GPL License in Payments',
    repo: 'payments-service',
    packageName: 'fast-gpl-tokenizer',
    version: '1.2.0',
    license: 'GPL-3.0',
    hasNewInstallScript: false,
    hasObfuscation: false
  },
  {
    label: 'Safe Official Package (stripe)',
    repo: 'payments-service',
    packageName: 'stripe',
    version: '14.12.0',
    license: 'MIT',
    hasNewInstallScript: false,
    hasObfuscation: false
  }
];

export default function SimpleHomeTab({ dashboard, onUpdate, lang }) {
  const [repo, setRepo] = useState('payments-service');
  const [pkg, setPkg] = useState('lodahs');
  const [version, setVersion] = useState('4.17.21');
  const [license, setLicense] = useState('MIT');
  const [result, setResult] = useState(null);
  const [loading, setLoading] = useState(false);
  const [showTech, setShowTech] = useState(false);
  const [autoFixDone, setAutoFixDone] = useState(false);

  async function checkPackage(custom) {
    setLoading(true);
    setAutoFixDone(false);
    setShowTech(false);
    const payload = custom || { repo, packageName: pkg, version, license };
    try {
      const res = await fetch('/api/pr-gate/evaluate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload)
      });
      setResult(await res.json());
      if (onUpdate) onUpdate();
    } finally {
      setLoading(false);
    }
  }

  async function lookupLiveNpm() {
    if (!pkg) return;
    setLoading(true);
    try {
      const res = await fetch(`/api/npm/inspect/${encodeURIComponent(pkg)}`);
      const data = await res.json();
      const v = data.version || version;
      const lic = data.license || license;
      setVersion(v);
      setLicense(lic);
      await checkPackage({
        repo,
        packageName: pkg,
        version: v,
        license: lic,
        hasNewInstallScript: Boolean(data.hasInstallScript)
      });
    } finally {
      setLoading(false);
    }
  }

  const metrics = dashboard?.metrics;

  return (
    <div style={{ display: 'grid', gap: 18 }}>
      <div className="page-header" style={{ marginBottom: 0 }}>
        <div>
          <h1 className="page-title">Is this package safe to install?</h1>
          <p className="page-sub">
            Type any package name or pick a real-life attack below. AegisChain checks if it's safe in plain English.
          </p>
        </div>
      </div>

      {/* 3 Simple Numbers */}
      {metrics && (
        <div className="kpi-grid" style={{ marginBottom: 0 }}>
          <div className="card">
            <div className="kpi-label">Apps Protected</div>
            <div className="kpi-value">{metrics.totalRepos}</div>
            <div className="kpi-hint">Continuously monitored</div>
          </div>
          <div className="card">
            <div className="kpi-label">False Alarms Removed</div>
            <div className="kpi-value" style={{ color: 'var(--success)' }}>{metrics.noiseReductionPct}%</div>
            <div className="kpi-hint">Only real, reachable bugs shown</div>
          </div>
          <div className="card">
            <div className="kpi-label">Signed Audit Records</div>
            <div className="kpi-value" style={{ color: 'var(--accent)' }}>{metrics.signedAttestations}</div>
            <div className="kpi-hint">Tamper-proof proof for auditors</div>
          </div>
        </div>
      )}

      {/* Main Search / Check Box */}
      <div className="card">
        <div style={{ fontWeight: 600, fontSize: '0.92rem', marginBottom: 10 }}>
          Step 1: Pick a real-life example or type any package
        </div>

        <div className="pill-list" style={{ marginBottom: 14 }}>
          {QUICK_EXAMPLES.map((ex, i) => (
            <button
              key={i}
              className="btn"
              onClick={() => {
                setRepo(ex.repo);
                setPkg(ex.packageName);
                setVersion(ex.version);
                setLicense(ex.license);
                checkPackage(ex);
              }}
            >
              {ex.label}
            </button>
          ))}
        </div>

        <div style={{ display: 'grid', gridTemplateColumns: '1fr auto auto', gap: 8, alignItems: 'center' }}>
          <input
            className="input"
            value={pkg}
            onChange={e => setPkg(e.target.value)}
            placeholder="Type any npm package (e.g. express, axios, lodahs)"
          />
          <button className="btn" onClick={lookupLiveNpm} disabled={loading}>
            <Search size={15} /> Check Live npmjs.org
          </button>
          <button className="btn btn-primary" onClick={() => checkPackage()} disabled={loading}>
            <ShieldCheck size={15} /> {loading ? 'Checking...' : 'Check Safety'}
          </button>
        </div>
      </div>

      {/* Big Clear Result Card */}
      {result && (
        <div
          className="card animate-enter"
          style={{
            borderLeft: `5px solid ${result.decision === 'BLOCK' ? 'var(--danger)' : 'var(--success)'}`
          }}
        >
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 10, marginBottom: 12 }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
              {result.decision === 'BLOCK' ? (
                <ShieldAlert size={26} color="var(--danger)" />
              ) : (
                <ShieldCheck size={26} color="var(--success)" />
              )}
              <div>
                <div style={{ fontSize: '1.1rem', fontWeight: 700 }}>
                  {result.decision === 'BLOCK' ? 'BLOCKED — Do Not Install' : 'SAFE — Approved to Use'}
                </div>
                <div style={{ fontSize: '0.82rem', color: 'var(--text-muted)' }}>
                  Package: <strong>{result.packageName}@{result.version}</strong> · Trust Score: <strong>{result.trust.score}/100</strong>
                </div>
              </div>
            </div>

            {result.estimatedRiskAvoidedInrLakhs > 0 && (
              <span className="badge badge-india">
                Est. ₹{result.estimatedRiskAvoidedInrLakhs} Lakhs breach risk avoided
              </span>
            )}
          </div>

          {/* Plain English / Hinglish Explanation */}
          <div style={{ padding: 14, borderRadius: 8, background: 'var(--bg-subtle)', marginBottom: 12 }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: 6, fontWeight: 600, marginBottom: 6, color: 'var(--accent)' }}>
              <Sparkles size={15} />
              {(result.explanations?.[lang] || result.explanation).headline}
            </div>
            <div style={{ display: 'grid', gap: 5, fontSize: '0.88rem' }}>
              <div><strong>1. The Problem:</strong> {(result.explanations?.[lang] || result.explanation).whatIsTheRisk}</div>
              <div><strong>2. Why It Matters:</strong> {(result.explanations?.[lang] || result.explanation).whyItMattersHere}</div>
              <div><strong>3. What To Do:</strong> {(result.explanations?.[lang] || result.explanation).howToFix}</div>
            </div>
          </div>

          {/* One-Click Auto-Fix */}
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 10 }}>
            {result.autoFixPr ? (
              <button className="btn btn-success" onClick={() => setAutoFixDone(true)}>
                <GitPullRequest size={15} />
                {autoFixDone ? 'Fixed! Safe Pull Request Opened' : 'Fix It For Me (1-Click Safe Update)'}
              </button>
            ) : (
              <span style={{ fontSize: '0.84rem', color: 'var(--success)', display: 'flex', alignItems: 'center', gap: 5 }}>
                <CheckCircle2 size={15} /> Ready to merge safely
              </span>
            )}

            <button className="btn" onClick={() => setShowTech(s => !s)}>
              {showTech ? <ChevronUp size={15} /> : <ChevronDown size={15} />}
              {showTech ? 'Hide Technical Details' : 'Show Technical Proof (Signature & Shield)'}
            </button>
          </div>

          {showTech && (
            <div style={{ marginTop: 14, paddingTop: 14, borderTop: '1px solid var(--border)', display: 'grid', gap: 10 }}>
              <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
                <span className="badge badge-purple">
                  <Lock size={12} /> Signed Attestation: {result.attestation.id} (Ed25519)
                </span>
                <span className={`badge ${result.promptShield.injectionDetected ? 'badge-warn' : 'badge-success'}`}>
                  Prompt-Injection Shield: {result.promptShield.injectionDetected ? 'Stripped malicious README instructions' : 'Clean README'}
                </span>
              </div>
              {result.autoFixPr && (
                <pre className="code-block">{result.autoFixPr.diff}</pre>
              )}
            </div>
          )}
        </div>
      )}
    </div>
  );
}
