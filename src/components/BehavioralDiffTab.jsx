import React, { useState, useEffect } from 'react';
import { GitCompare, AlertTriangle, ShieldCheck } from 'lucide-react';

export default function BehavioralDiffTab() {
  const [selectedPkg, setSelectedPkg] = useState('event-stream-helper');
  const [diffData, setDiffData] = useState(null);

  useEffect(() => {
    fetch(`/api/behavioral-diff/samples/${selectedPkg}`)
      .then(r => r.json())
      .then(setDiffData);
  }, [selectedPkg]);

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">Behavioral Diff for Package Updates (vN vs vN+1)</h1>
          <p className="page-sub">
            Detects newly introduced network calls, install scripts, obfuscated payloads, and secret access between versions (xz-backdoor defense).
          </p>
        </div>
        <div className="pill-list">
          <button
            className={`btn ${selectedPkg === 'event-stream-helper' ? 'btn-primary' : ''}`}
            onClick={() => setSelectedPkg('event-stream-helper')}
          >
            event-stream-helper (2.1.0 → 2.1.1)
          </button>
          <button
            className={`btn ${selectedPkg === 'axios' ? 'btn-primary' : ''}`}
            onClick={() => setSelectedPkg('axios')}
          >
            axios (1.7.6 → 1.7.7)
          </button>
        </div>
      </div>

      {diffData && (
        <div style={{ display: 'grid', gap: 16 }}>
          <div className="card" style={{ borderColor: diffData.verdict.startsWith('BLOCK') ? 'rgba(244, 63, 94, 0.45)' : 'rgba(16, 185, 129, 0.4)' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 10 }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                <GitCompare size={20} color="#38bdf8" />
                <strong style={{ fontSize: '1.05rem' }}>
                  {diffData.packageName}: {diffData.fromVersion} → {diffData.toVersion}
                </strong>
              </div>
              <div style={{ display: 'flex', gap: 8 }}>
                <span className={`badge ${diffData.verdict.startsWith('BLOCK') ? 'badge-danger' : 'badge-success'}`}>
                  {diffData.verdict.startsWith('BLOCK') ? <AlertTriangle size={13} /> : <ShieldCheck size={13} />}
                  {diffData.verdict}
                </span>
                <span className="badge badge-warn">Risk Delta: +{diffData.riskDelta}</span>
              </div>
            </div>
            <p style={{ margin: '10px 0 0', color: 'var(--text-secondary)', fontSize: '0.88rem' }}>{diffData.summary}</p>
          </div>

          {diffData.newBehaviors.length > 0 && (
            <div className="card">
              <h3 className="card-title" style={{ color: '#fb7185' }}>
                Newly Introduced Capabilities in {diffData.toVersion}
              </h3>
              <table className="table">
                <thead>
                  <tr>
                    <th>Category</th>
                    <th>Severity</th>
                    <th>Location</th>
                    <th>Detected Pattern / Snippet</th>
                  </tr>
                </thead>
                <tbody>
                  {diffData.newBehaviors.map((b, idx) => (
                    <tr key={idx}>
                      <td><strong>{b.category}</strong><div style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>{b.description}</div></td>
                      <td><span className={`badge ${b.severity === 'CRITICAL' ? 'badge-danger' : 'badge-warn'}`}>{b.severity}</span></td>
                      <td>{b.line ? `Line ${b.line}` : 'package.json'}</td>
                      <td><code>{b.snippet}</code></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          <div className="grid-2">
            <div className="card">
              <h4 style={{ margin: '0 0 8px', color: 'var(--text-muted)' }}>v{diffData.fromVersion} (Baseline)</h4>
              <pre className="code-block" style={{ marginBottom: 10 }}>{JSON.stringify({ scripts: diffData.vNScripts }, null, 2)}</pre>
              <pre className="code-block">{diffData.vNCode}</pre>
            </div>
            <div className="card">
              <h4 style={{ margin: '0 0 8px', color: diffData.newBehaviors.length > 0 ? '#fb7185' : '#34d399' }}>
                v{diffData.toVersion} (Candidate Update)
              </h4>
              <pre className="code-block" style={{ marginBottom: 10 }}>{JSON.stringify({ scripts: diffData.vNPlus1Scripts }, null, 2)}</pre>
              <pre className="code-block">{diffData.vNPlus1Code}</pre>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
