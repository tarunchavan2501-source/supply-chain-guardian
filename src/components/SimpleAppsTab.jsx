import React, { useState } from 'react';
import { CheckCircle2, AlertTriangle, FileCode2, Crosshair, PlusCircle } from 'lucide-react';

export default function SimpleAppsTab({ dashboard, onUpdate }) {
  const [selectedSbom, setSelectedSbom] = useState(null);
  const [expandedRepo, setExpandedRepo] = useState(null);
  const [newAppName, setNewAppName] = useState('');
  const [newTeam, setNewTeam] = useState('');

  async function viewSbom(repoId) {
    const res = await fetch(`/api/sbom/${repoId}`);
    setSelectedSbom(await res.json());
  }

  async function addApp(e) {
    e.preventDefault();
    if (!newAppName.trim() || !newTeam.trim()) return;
    await fetch('/api/repos', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: newAppName.trim(), team: newTeam.trim(), criticality: 'HIGH' })
    });
    setNewAppName('');
    setNewTeam('');
    if (onUpdate) onUpdate();
  }

  const repos = dashboard?.repos || [];

  return (
    <div style={{ display: 'grid', gap: 18 }}>
      <div className="page-header" style={{ marginBottom: 0 }}>
        <div>
          <h1 className="page-title">My Apps & Real Bug Check</h1>
          <p className="page-sub">
            We only alert you when a bug is actually used in your app's code — ignoring harmless unused bugs.
          </p>
        </div>
      </div>

      {/* App Cards */}
      <div className="grid-2">
        {repos.map(r => (
          <div key={r.id} className="card">
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: 8, marginBottom: 10 }}>
              <div>
                <div style={{ fontWeight: 700, fontSize: '1.02rem' }}>{r.name}</div>
                <div style={{ fontSize: '0.8rem', color: 'var(--text-muted)' }}>Team: {r.team} · {r.dependencyCount} packages</div>
              </div>
              {r.reachableCves > 0 ? (
                <span className="badge badge-danger">
                  <AlertTriangle size={12} /> {r.reachableCves} Real Bug(s)
                </span>
              ) : (
                <span className="badge badge-success">
                  <CheckCircle2 size={12} /> Healthy
                </span>
              )}
            </div>

            <div style={{ fontSize: '0.83rem', color: 'var(--text-secondary)', marginBottom: 12 }}>
              {r.suppressedCves > 0
                ? `Ignored ${r.suppressedCves} false alarm(s) because your code never calls the buggy function.`
                : 'No false alarms or unused vulnerable functions.'}
            </div>

            <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
              <button
                className="btn"
                onClick={() => setExpandedRepo(expandedRepo === r.id ? null : r.id)}
              >
                <Crosshair size={14} /> {expandedRepo === r.id ? 'Hide Details' : 'See Bug Details'}
              </button>
              <button className="btn" onClick={() => viewSbom(r.id)}>
                <FileCode2 size={14} /> View Parts List (SBOM)
              </button>
            </div>

            {expandedRepo === r.id && (
              <div style={{ marginTop: 12, paddingTop: 12, borderTop: '1px solid var(--border)', display: 'grid', gap: 8 }}>
                {r.findings.length === 0 ? (
                  <div style={{ fontSize: '0.82rem', color: 'var(--success)' }}>No known vulnerabilities in this app.</div>
                ) : (
                  r.findings.map((f, idx) => (
                    <div key={idx} style={{ padding: 10, borderRadius: 8, background: 'var(--bg-subtle)', fontSize: '0.82rem' }}>
                      <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: 4 }}>
                        <strong>{f.package}@{f.installedVersion} ({f.cveId})</strong>
                        <span className={`badge ${f.reachable ? 'badge-danger' : 'badge-success'}`}>
                          {f.reachable ? 'USED IN CODE' : 'NOT USED (SAFE)'}
                        </span>
                      </div>
                      <div style={{ color: 'var(--text-muted)' }}>{f.rationale}</div>
                    </div>
                  ))
                )}
              </div>
            )}
          </div>
        ))}
      </div>

      {/* Add New App */}
      <div className="card">
        <div style={{ fontWeight: 600, marginBottom: 10, display: 'flex', alignItems: 'center', gap: 7 }}>
          <PlusCircle size={16} color="var(--accent)" /> Add Another App
        </div>
        <form onSubmit={addApp} style={{ display: 'flex', gap: 10, flexWrap: 'wrap' }}>
          <input
            className="input"
            style={{ flex: 1, minWidth: 180 }}
            value={newAppName}
            onChange={e => setNewAppName(e.target.value)}
            placeholder="App name (e.g. upi-wallet-api)"
          />
          <input
            className="input"
            style={{ flex: 1, minWidth: 160 }}
            value={newTeam}
            onChange={e => setNewTeam(e.target.value)}
            placeholder="Team name (e.g. Payments)"
          />
          <button type="submit" className="btn btn-primary">Add App</button>
        </form>
      </div>

      {/* SBOM Modal / Panel */}
      {selectedSbom && (
        <div className="card animate-enter">
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 10 }}>
            <strong>CycloneDX {selectedSbom.specVersion} Parts List — {selectedSbom.metadata.component.name}</strong>
            <button className="btn" onClick={() => setSelectedSbom(null)}>Close</button>
          </div>
          <pre className="code-block" style={{ maxHeight: 240 }}>
            {JSON.stringify(selectedSbom, null, 2)}
          </pre>
        </div>
      )}
    </div>
  );
}
