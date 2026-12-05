import React, { useState, useEffect } from 'react';
import { Network, Play, Download, CheckCircle2, Lock, Radio } from 'lucide-react';

export default function SimpleImpactAndAuditTab({ onUpdate }) {
  const [packages, setPackages] = useState([]);
  const [selectedPkg, setSelectedPkg] = useState(null);
  const [simCount, setSimCount] = useState(10);
  const [batchResult, setBatchResult] = useState(null);
  const [compliance, setCompliance] = useState(null);
  const [threatSweep, setThreatSweep] = useState(null);
  const [attestations, setAttestations] = useState([]);
  const [verifiedMap, setVerifiedMap] = useState({});

  useEffect(() => {
    fetch('/api/blast-radius').then(r => r.json()).then(d => {
      setPackages(d);
      if (d.length > 0) setSelectedPkg(d[0]);
    });
    fetch('/api/compliance').then(r => r.json()).then(setCompliance);
    fetch('/api/attestations').then(r => r.json()).then(d => setAttestations(d.attestations || []));
  }, []);

  async function runBatch() {
    const res = await fetch('/api/simulations/batch', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ count: simCount })
    });
    setBatchResult(await res.json());
    const attRes = await fetch('/api/attestations').then(r => r.json());
    setAttestations(attRes.attestations || []);
    if (onUpdate) onUpdate();
  }

  async function runThreatSweep() {
    const res = await fetch('/api/threat-feed/rescan', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ advisoryId: 'ADV-2026-9901' })
    });
    setThreatSweep(await res.json());
  }

  async function verifyAtt(id) {
    const res = await fetch(`/api/attestations/${id}/verify`, { method: 'POST' });
    const data = await res.json();
    setVerifiedMap(prev => ({ ...prev, [id]: data.valid }));
  }

  function downloadReport() {
    if (!compliance) return;
    const blob = new Blob([JSON.stringify(compliance, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'aegischain-audit-report.json';
    a.click();
    URL.revokeObjectURL(url);
  }

  return (
    <div style={{ display: 'grid', gap: 18 }}>
      <div className="page-header" style={{ marginBottom: 0 }}>
        <div>
          <h1 className="page-title">Blast Radius, Batch Test & Compliance</h1>
          <p className="page-sub">
            See which apps break if a package is hacked, test N updates at once, and export India & Global audit reports.
          </p>
        </div>
      </div>

      {/* Blast Radius + Zero-Build Sweep */}
      <div className="grid-2">
        <div className="card">
          <h3 className="card-title">
            <Network size={18} color="var(--accent)" /> If a Package Is Hacked, Who Is Affected?
          </h3>
          <div className="pill-list" style={{ marginBottom: 12 }}>
            {packages.slice(0, 6).map(p => (
              <button
                key={p.package}
                className={`btn ${selectedPkg?.package === p.package ? 'btn-primary' : ''}`}
                onClick={() => setSelectedPkg(p)}
              >
                {p.package} ({p.repoCount})
              </button>
            ))}
          </div>
          {selectedPkg && (
            <div style={{ padding: 12, borderRadius: 8, background: 'var(--bg-subtle)' }}>
              <div style={{ fontWeight: 700, marginBottom: 6 }}>
                {selectedPkg.package} affects {selectedPkg.repoCount} app(s) across {selectedPkg.teamCount} team(s):
              </div>
              <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }}>
                {selectedPkg.repos.map((r, i) => (
                  <span key={i} className="badge badge-accent">{r.name} ({r.team})</span>
                ))}
              </div>
            </div>
          )}
        </div>

        <div className="card">
          <h3 className="card-title">
            <Radio size={18} color="var(--danger)" /> Instant Zero-Day Alert (No Rebuild Needed)
          </h3>
          <p style={{ fontSize: '0.84rem', color: 'var(--text-muted)', marginTop: 0 }}>
            If a new hack is announced at 2 AM, AegisChain checks all saved app part-lists (SBOMs) in under a second.
          </p>
          <button className="btn btn-danger" onClick={runThreatSweep}>
            Simulate Zero-Day Attack (ua-parser-js)
          </button>
          {threatSweep && (
            <div style={{ marginTop: 12, padding: 10, borderRadius: 8, background: 'var(--danger-soft)', fontSize: '0.83rem' }}>
              <strong>Found {threatSweep.affectedCount} affected app(s):</strong>{' '}
              {threatSweep.affectedRepos.map(a => `${a.repo} (${a.team})`).join(', ')}
            </div>
          )}
        </div>
      </div>

      {/* Run N Simulations */}
      <div className="card">
        <h3 className="card-title">
          <Play size={18} color="var(--success)" /> Run N Checks at Once
        </h3>
        <div style={{ display: 'flex', gap: 10, alignItems: 'center', flexWrap: 'wrap' }}>
          <input
            type="number"
            min="1"
            max="50"
            className="input"
            style={{ width: 90 }}
            value={simCount}
            onChange={e => setSimCount(Number(e.target.value))}
          />
          <button className="btn btn-primary" onClick={runBatch}>
            Test {simCount} Updates Now
          </button>
          {batchResult && (
            <span className="badge badge-success" style={{ fontSize: '0.82rem', padding: '5px 10px' }}>
              Tested {batchResult.totalRun} · Blocked {batchResult.blockedCount} risky · Saved ₹{batchResult.totalRiskAvoidedInrLakhs} Lakhs
            </span>
          )}
        </div>
      </div>

      {/* Audit & Compliance */}
      <div className="grid-2">
        <div className="card">
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 10 }}>
            <h3 className="card-title" style={{ margin: 0 }}>Audit & Compliance Ready</h3>
            <button className="btn btn-success" onClick={downloadReport}>
              <Download size={14} /> Export Report
            </button>
          </div>
          <div style={{ display: 'grid', gap: 8 }}>
            {(compliance?.frameworks || []).map(fw => (
              <div key={fw.id} style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', padding: '8px 10px', borderRadius: 8, background: 'var(--bg-subtle)', fontSize: '0.84rem' }}>
                <strong>{fw.name}</strong>
                <span className="badge badge-success"><CheckCircle2 size={12} /> Ready</span>
              </div>
            ))}
          </div>
        </div>

        <div className="card">
          <h3 className="card-title">
            <Lock size={18} color="var(--purple)" /> Signed Decision Proof (Latest 4)
          </h3>
          <div style={{ display: 'grid', gap: 8 }}>
            {attestations.slice(0, 4).map(att => (
              <div key={att.id} style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8, padding: '8px 10px', borderRadius: 8, background: 'var(--bg-subtle)', fontSize: '0.82rem' }}>
                <div>
                  <strong>{att.statement.predicate.repo}</strong> · {att.statement.predicate.decision}
                </div>
                <button className="btn" style={{ minHeight: 28, padding: '3px 9px', fontSize: '0.75rem' }} onClick={() => verifyAtt(att.id)}>
                  {verifiedMap[att.id] ? '✓ Verified' : 'Verify Proof'}
                </button>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}
