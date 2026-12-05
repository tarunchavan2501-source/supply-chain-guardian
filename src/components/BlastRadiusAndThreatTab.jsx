import React, { useState, useEffect } from 'react';
import { Network, Radio, AlertTriangle, Users, Box } from 'lucide-react';

export default function BlastRadiusAndThreatTab() {
  const [packages, setPackages] = useState([]);
  const [selectedPkg, setSelectedPkg] = useState(null);
  const [advisories, setAdvisories] = useState([]);
  const [rescanResult, setRescanResult] = useState(null);

  useEffect(() => {
    fetch('/api/blast-radius').then(r => r.json()).then(data => {
      setPackages(data);
      if (data.length > 0) setSelectedPkg(data[0]);
    });
    fetch('/api/threat-feed/advisories').then(r => r.json()).then(setAdvisories);
  }, []);

  async function triggerRescan(advisoryId) {
    const res = await fetch('/api/threat-feed/rescan', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ advisoryId })
    });
    setRescanResult(await res.json());
  }

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">Blast Radius Map & Live Threat Feed Watch</h1>
          <p className="page-sub">
            Click any dependency to trace every affected repository and team, or trigger an instant zero-build SBOM sweep on new advisories.
          </p>
        </div>
      </div>

      {/* Blast Radius Map */}
      <div className="grid-2" style={{ marginBottom: 18 }}>
        <div className="card">
          <h3 className="card-title">
            <Network size={18} color="#38bdf8" /> Shared Dependencies (Click to Inspect Blast Radius)
          </h3>
          <div style={{ display: 'grid', gap: 8 }}>
            {packages.map(p => (
              <button
                key={p.package}
                className={`btn ${selectedPkg?.package === p.package ? 'btn-primary' : ''}`}
                style={{ justifyContent: 'space-between', width: '100%' }}
                onClick={() => setSelectedPkg(p)}
              >
                <span><Box size={14} style={{ verticalAlign: 'middle', marginRight: 6 }} />{p.package}</span>
                <span style={{ fontSize: '0.76rem', opacity: 0.9 }}>
                  {p.repoCount} repo(s) · {p.teamCount} team(s) · Blast {p.blastScore}
                </span>
              </button>
            ))}
          </div>
        </div>

        <div className="card">
          <h3 className="card-title">
            <Users size={18} color="#a78bfa" /> Downstream Impact Graph
          </h3>
          {selectedPkg && (
            <div>
              <div style={{ padding: 14, borderRadius: 10, background: 'var(--bg-subtle)', border: '1px solid var(--border)', marginBottom: 14, textAlign: 'center' }}>
                <div style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>COMPROMISED PACKAGE</div>
                <div style={{ fontSize: '1.15rem', fontWeight: 700, color: '#fb7185' }}>{selectedPkg.package}</div>
                <div style={{ fontSize: '0.78rem', color: 'var(--text-secondary)' }}>
                  Versions in org: {selectedPkg.versions.join(', ')}
                </div>
              </div>

              <div style={{ textAlign: 'center', color: '#64748b', marginBottom: 10, fontSize: '0.8rem' }}>
                ↓ Impacts {selectedPkg.repoCount} Repository(ies) across {selectedPkg.teamCount} Team(s) ↓
              </div>

              <div style={{ display: 'grid', gap: 10 }}>
                {selectedPkg.repos.map((r, idx) => (
                  <div key={idx} style={{ padding: 12, borderRadius: 8, background: 'var(--bg-subtle)', border: '1px solid var(--border)', display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                    <div>
                      <strong>{r.name}</strong>
                      <div style={{ fontSize: '0.76rem', color: 'var(--text-muted)' }}>
                        Team: {r.team} · {r.direct ? 'Direct' : 'Transitive'} dep (v{r.version})
                      </div>
                    </div>
                    <span className={`badge ${r.criticality === 'CRITICAL' ? 'badge-danger' : 'badge-warn'}`}>
                      {r.criticality}
                    </span>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      </div>

      {/* Live Threat Feed Watch */}
      <div className="card">
        <h3 className="card-title">
          <Radio size={18} color="#f43f5e" /> Live Threat Feed Watch (Zero-Build SBOM Re-Scan)
        </h3>
        <div style={{ display: 'grid', gap: 10, marginBottom: 14 }}>
          {advisories.map(adv => (
            <div key={adv.id} style={{ padding: 12, borderRadius: 8, background: 'var(--bg-subtle)', border: '1px solid var(--border)', display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 10 }}>
              <div>
                <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                  <span className="badge badge-danger">{adv.severity}</span>
                  <strong>{adv.id}: {adv.package} ({adv.affectedRange})</strong>
                </div>
                <div style={{ fontSize: '0.82rem', color: 'var(--text-muted)', marginTop: 4 }}>{adv.title} · Source: {adv.source}</div>
              </div>
              <button className="btn btn-danger" onClick={() => triggerRescan(adv.id)}>
                <AlertTriangle size={14} /> Re-Scan All Stored SBOMs
              </button>
            </div>
          ))}
        </div>

        {rescanResult && (
          <div style={{ padding: 14, borderRadius: 10, background: 'var(--bg-subtle)', border: '1px solid rgba(244, 63, 94, 0.35)' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 10 }}>
              <strong>Instant SBOM Sweep Complete ({rescanResult.advisory.id})</strong>
              <span className="badge badge-danger">
                Alerted {rescanResult.affectedCount} of {rescanResult.scannedSbomsCount} Repos (0 builds triggered)
              </span>
            </div>
            {rescanResult.affectedRepos.length === 0 ? (
              <p style={{ margin: 0, color: '#34d399' }}>No stored SBOMs are affected by this advisory.</p>
            ) : (
              <table className="table">
                <thead>
                  <tr>
                    <th>Affected Repo</th>
                    <th>Owning Team</th>
                    <th>Installed Version</th>
                    <th>CycloneDX Serial</th>
                  </tr>
                </thead>
                <tbody>
                  {rescanResult.affectedRepos.map((ar, i) => (
                    <tr key={i}>
                      <td><strong>{ar.repo}</strong></td>
                      <td>{ar.team}</td>
                      <td><code>{ar.matchedPackage}@{ar.installedVersion}</code></td>
                      <td><code style={{ fontSize: '0.74rem' }}>{ar.sbomSerial}</code></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
