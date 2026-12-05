import React, { useState } from 'react';
import { Play, PlusCircle, FileWarning, IndianRupee, CheckCircle2, XCircle } from 'lucide-react';

export default function BatchSimulatorTab({ onDataUpdated }) {
  const [simCount, setSimCount] = useState(12);
  const [batchResult, setBatchResult] = useState(null);
  const [loadingBatch, setLoadingBatch] = useState(false);

  // Add custom repo state
  const [repoName, setRepoName] = useState('upi-settlement-worker');
  const [teamName, setTeamName] = useState('UPI Core Team');
  const [criticality, setCriticality] = useState('CRITICAL');
  const [repoAddedMsg, setRepoAddedMsg] = useState('');

  // CERT-In 6-hour dossier
  const [certInDossier, setCertInDossier] = useState(null);

  async function runBatchSimulations(e) {
    if (e) e.preventDefault();
    setLoadingBatch(true);
    try {
      const res = await fetch('/api/simulations/batch', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ count: simCount })
      });
      setBatchResult(await res.json());
      if (onDataUpdated) onDataUpdated();
    } finally {
      setLoadingBatch(false);
    }
  }

  async function handleAddRepo(e) {
    e.preventDefault();
    const res = await fetch('/api/repos', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: repoName, team: teamName, criticality })
    });
    const created = await res.json();
    setRepoAddedMsg(`Registered "${created.name}" (${created.team}) in Guardian SBOM registry.`);
    if (onDataUpdated) onDataUpdated();
  }

  async function loadCertInDossier() {
    const res = await fetch('/api/cert-in/dossier');
    setCertInDossier(await res.json());
  }

  return (
    <div style={{ display: 'grid', gap: 18 }}>
      <div className="page-header" style={{ marginBottom: 4 }}>
        <div>
          <h1 className="page-title">N-Scale Simulation Runner & CERT-In Dossier</h1>
          <p className="page-sub">
            Stress-test N concurrent PRs, onboard unlimited custom repositories, and generate 6-hour CERT-In compliance dossiers.
          </p>
        </div>
      </div>

      {/* Run N Simulations */}
      <div className="card">
        <h3 className="card-title">
          <Play size={18} color="#38bdf8" /> Run N PR & Dependency Simulations
        </h3>
        <form onSubmit={runBatchSimulations} style={{ display: 'flex', gap: 10, alignItems: 'center', flexWrap: 'wrap', marginBottom: 14 }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <label style={{ fontSize: '0.84rem', color: 'var(--text-muted)' }}>Number of Simulations (N):</label>
            <input
              type="number"
              min="1"
              max="50"
              className="input"
              style={{ width: 90 }}
              value={simCount}
              onChange={e => setSimCount(Number(e.target.value))}
            />
          </div>
          <div className="pill-list">
            {[5, 12, 25, 40].map(n => (
              <button key={n} type="button" className="btn" onClick={() => setSimCount(n)}>
                N = {n}
              </button>
            ))}
          </div>
          <button type="submit" className="btn btn-primary" disabled={loadingBatch}>
            <Play size={15} /> {loadingBatch ? 'Running...' : `Execute ${simCount} Simulations`}
          </button>
        </form>

        {batchResult && (
          <div>
            <div className="kpi-grid" style={{ marginBottom: 14 }}>
              <div className="card" style={{ background: 'var(--bg-subtle)' }}>
                <div className="kpi-label">Total Executed</div>
                <div className="kpi-value">{batchResult.totalRun}</div>
                <div className="kpi-hint">{batchResult.executedAtIST}</div>
              </div>
              <div className="card" style={{ background: 'var(--bg-subtle)' }}>
                <div className="kpi-label">Risky PRs Blocked</div>
                <div className="kpi-value" style={{ color: '#fb7185' }}>{batchResult.blockedCount}</div>
                <div className="kpi-hint">{batchResult.allowedCount} safe PRs allowed</div>
              </div>
              <div className="card" style={{ background: 'var(--bg-subtle)' }}>
                <div className="kpi-label">Est. Breach Cost Avoided</div>
                <div className="kpi-value" style={{ color: '#34d399', display: 'flex', alignItems: 'center', gap: 4 }}>
                  <IndianRupee size={22} />{batchResult.totalRiskAvoidedInrLakhs}L
                </div>
                <div className="kpi-hint">Indian FinTech impact model</div>
              </div>
            </div>

            <div className="table-wrap" style={{ maxHeight: 300, overflowY: 'auto' }}>
              <table className="table">
                <thead>
                  <tr>
                    <th>#</th>
                    <th>PR</th>
                    <th>Repo</th>
                    <th>Package</th>
                    <th>Decision</th>
                    <th>Trust</th>
                    <th>Attestation</th>
                  </tr>
                </thead>
                <tbody>
                  {batchResult.runs.map(r => (
                    <tr key={r.index}>
                      <td>{r.index}</td>
                      <td>#{r.prNumber}</td>
                      <td>{r.repo}</td>
                      <td><code>{r.packageName}@{r.version}</code></td>
                      <td>
                        {r.decision === 'BLOCK' ? (
                          <span className="badge badge-danger"><XCircle size={12} /> BLOCK</span>
                        ) : (
                          <span className="badge badge-success"><CheckCircle2 size={12} /> ALLOW</span>
                        )}
                      </td>
                      <td>{r.trustScore}/100</td>
                      <td><code>{r.attestationId}</code></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}
      </div>

      {/* Add Custom Repo + CERT-In 6-Hour Dossier */}
      <div className="grid-2">
        <div className="card">
          <h3 className="card-title">
            <PlusCircle size={18} color="#34d399" /> Onboard New Repository
          </h3>
          <form onSubmit={handleAddRepo} style={{ display: 'grid', gap: 10 }}>
            <div>
              <label style={{ fontSize: '0.78rem', color: 'var(--text-muted)' }}>Repository Name</label>
              <input className="input" value={repoName} onChange={e => setRepoName(e.target.value)} />
            </div>
            <div>
              <label style={{ fontSize: '0.78rem', color: 'var(--text-muted)' }}>Owning Team</label>
              <input className="input" value={teamName} onChange={e => setTeamName(e.target.value)} />
            </div>
            <div>
              <label style={{ fontSize: '0.78rem', color: 'var(--text-muted)' }}>Criticality</label>
              <select className="select" value={criticality} onChange={e => setCriticality(e.target.value)}>
                <option value="CRITICAL">CRITICAL</option>
                <option value="HIGH">HIGH</option>
                <option value="MEDIUM">MEDIUM</option>
              </select>
            </div>
            <button type="submit" className="btn btn-success">Add Repo & Index SBOM</button>
            {repoAddedMsg && <div style={{ fontSize: '0.82rem', color: '#34d399' }}>{repoAddedMsg}</div>}
          </form>
        </div>

        <div className="card">
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 12 }}>
            <h3 className="card-title" style={{ margin: 0 }}>
              <FileWarning size={18} color="#fb923c" /> CERT-In 6-Hour Incident Dossier
            </h3>
            <button className="btn btn-primary" onClick={loadCertInDossier}>Generate Dossier</button>
          </div>
          <p style={{ fontSize: '0.82rem', color: 'var(--text-muted)', marginTop: 0 }}>
            Under CERT-In Directions (2022), supply-chain incidents must be reported within 6 hours. Generate an instant audit-ready dossier with reachable call-sites.
          </p>
          {certInDossier && (
            <pre className="code-block" style={{ maxHeight: 220 }}>
              {JSON.stringify(certInDossier, null, 2)}
            </pre>
          )}
        </div>
      </div>
    </div>
  );
}
