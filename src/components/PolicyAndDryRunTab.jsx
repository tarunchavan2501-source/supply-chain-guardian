import React, { useState, useEffect } from 'react';
import { FileCode, PlayCircle, CheckCircle2, ShieldPlus } from 'lucide-react';

const PRESET_PROMPTS = [
  'Block any GPL package in the payments service',
  'Require trust score >= 70 for auth-gateway',
  'Block typosquatting packages across all services',
  'Block packages with new install scripts or obfuscated code'
];

export default function PolicyAndDryRunTab({ onPolicyUpdated }) {
  const [naturalLanguage, setNaturalLanguage] = useState(PRESET_PROMPTS[0]);
  const [compiled, setCompiled] = useState(null);
  const [dryRun, setDryRun] = useState(null);
  const [policies, setPolicies] = useState([]);
  const [approvedMsg, setApprovedMsg] = useState('');

  async function loadPolicies() {
    const res = await fetch('/api/policies');
    setPolicies(await res.json());
  }

  useEffect(() => {
    loadPolicies();
  }, []);

  async function handleCompile(e) {
    if (e) e.preventDefault();
    setApprovedMsg('');
    const res = await fetch('/api/policies/compile', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ naturalLanguage })
    });
    const data = await res.json();
    setCompiled(data.compiled);
    setDryRun(data.dryRun);
  }

  async function handleApprove() {
    if (!compiled) return;
    const res = await fetch('/api/policies/approve', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ compiled })
    });
    const saved = await res.json();
    setApprovedMsg(`Policy "${saved.name}" is now ACTIVE and enforced in CI/CD.`);
    await loadPolicies();
    if (onPolicyUpdated) onPolicyUpdated();
  }

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">Natural Language to OPA/Rego & Dry-Run Simulator</h1>
          <p className="page-sub">
            Convert plain-English security intent into enforceable OPA/Rego policies and replay against 30 days of PRs before enforcing.
          </p>
        </div>
      </div>

      {/* NL Input */}
      <div className="card" style={{ marginBottom: 18 }}>
        <h3 className="card-title">
          <FileCode size={18} color="#38bdf8" /> Author Policy in Plain English
        </h3>
        <div className="pill-list" style={{ marginBottom: 12 }}>
          {PRESET_PROMPTS.map((p, idx) => (
            <button key={idx} className="btn" onClick={() => setNaturalLanguage(p)}>
              {p}
            </button>
          ))}
        </div>
        <form onSubmit={handleCompile} style={{ display: 'flex', gap: 10 }}>
          <input
            className="input"
            value={naturalLanguage}
            onChange={e => setNaturalLanguage(e.target.value)}
            placeholder="e.g. Block any GPL package in the payments service"
          />
          <button type="submit" className="btn btn-primary" style={{ whiteSpace: 'nowrap' }}>
            <PlayCircle size={16} /> Compile & Dry-Run
          </button>
        </form>

        {compiled && dryRun && (
          <div style={{ marginTop: 18 }} className="grid-2">
            <div>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 8 }}>
                <strong style={{ fontSize: '0.88rem' }}>Generated OPA / Rego Policy</strong>
                <span className="badge badge-accent">{compiled.ruleType}</span>
              </div>
              <pre className="code-block">{compiled.rego}</pre>
              <div style={{ marginTop: 12, display: 'flex', alignItems: 'center', gap: 10 }}>
                <button className="btn btn-success" onClick={handleApprove}>
                  <ShieldPlus size={15} /> Approve & Enforce Policy
                </button>
                {approvedMsg && (
                  <span style={{ fontSize: '0.82rem', color: '#34d399', display: 'flex', alignItems: 'center', gap: 5 }}>
                    <CheckCircle2 size={14} /> {approvedMsg}
                  </span>
                )}
              </div>
            </div>

            <div>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 8 }}>
                <strong style={{ fontSize: '0.88rem' }}>30-Day PR Dry-Run Simulation</strong>
                <span className={`badge ${dryRun.wouldBlockCount > 0 ? 'badge-warn' : 'badge-success'}`}>
                  Would block {dryRun.wouldBlockCount} / {dryRun.totalPrsReplayed} PRs ({dryRun.breakageRatePct}%)
                </span>
              </div>
              <table className="table">
                <thead>
                  <tr>
                    <th>PR</th>
                    <th>Repo</th>
                    <th>Outcome</th>
                  </tr>
                </thead>
                <tbody>
                  {dryRun.results.map(r => (
                    <tr key={r.prNumber}>
                      <td>
                        <strong>#{r.prNumber}</strong>
                        <div style={{ fontSize: '0.74rem', color: 'var(--text-muted)' }}>{r.title}</div>
                      </td>
                      <td>{r.repo}</td>
                      <td>
                        {r.wouldBlock ? (
                          <div>
                            <span className="badge badge-danger">WOULD BLOCK</span>
                            <div style={{ fontSize: '0.74rem', color: '#fb7185', marginTop: 3 }}>
                              {r.reasons[0]}
                            </div>
                          </div>
                        ) : (
                          <span className="badge badge-success">ALLOW</span>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}
      </div>

      {/* Active Policies */}
      <div className="card">
        <h3 className="card-title">Active Enforced Policies ({policies.length})</h3>
        <div style={{ display: 'grid', gap: 12 }}>
          {policies.map(pol => (
            <div key={pol.id} className="card" style={{ background: 'var(--bg-subtle)' }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 6 }}>
                <strong>{pol.name}</strong>
                <span className="badge badge-success">{pol.status}</span>
              </div>
              <div style={{ fontSize: '0.8rem', color: 'var(--text-muted)', marginBottom: 8 }}>
                Intent: "{pol.naturalLanguage}" · Scope: <code>{pol.targetRepo}</code>
              </div>
              <pre className="code-block">{pol.rego}</pre>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
