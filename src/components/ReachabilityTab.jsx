import React, { useState } from 'react';
import { Crosshair, CheckCircle2, AlertOctagon, Play } from 'lucide-react';

export default function ReachabilityTab({ dashboard }) {
  const [packageName, setPackageName] = useState('lodash');
  const [vulnerableSymbol, setVulnerableSymbol] = useState('template');
  const [sourceCode, setSourceCode] = useState(`import _ from 'lodash';

export function formatOrder(items) {
  // Uses _.pick only — _.template is never called
  return items.map(i => _.pick(i, ['id', 'total']));
}`);
  const [customResult, setCustomResult] = useState(null);

  async function runCustomAnalysis(e) {
    e.preventDefault();
    const res = await fetch('/api/reachability/analyze', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ packageName, vulnerableSymbol, sourceCode })
    });
    setCustomResult(await res.json());
  }

  const allFindings = (dashboard?.repos || []).flatMap(r =>
    r.findings.map(f => ({ ...f, repo: r.name, team: r.team }))
  );

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">Reachability-Aware CVE Triage</h1>
          <p className="page-sub">
            Static call-graph analysis checks whether vulnerable functions are actually invoked in your code, eliminating dead-code alert noise.
          </p>
        </div>
      </div>

      {/* Repo Findings Table */}
      <div className="card" style={{ marginBottom: 18 }}>
        <h3 className="card-title">
          <Crosshair size={18} color="#38bdf8" /> Cross-Repo Vulnerability Reachability Matrix
        </h3>
        <table className="table">
          <thead>
            <tr>
              <th>CVE</th>
              <th>Repository</th>
              <th>Package</th>
              <th>Vulnerable Symbol</th>
              <th>Status</th>
              <th>Call-Graph Evidence</th>
            </tr>
          </thead>
          <tbody>
            {allFindings.map((f, idx) => (
              <tr key={idx}>
                <td>
                  <strong>{f.cveId}</strong>
                  <div style={{ fontSize: '0.74rem', color: 'var(--text-muted)' }}>CVSS {f.cvss} ({f.severity})</div>
                </td>
                <td>{f.repo}</td>
                <td><code>{f.package}@{f.installedVersion}</code></td>
                <td><code>{f.vulnerableSymbols.join(', ')}()</code></td>
                <td>
                  {f.reachable ? (
                    <span className="badge badge-danger"><AlertOctagon size={13} /> REACHABLE</span>
                  ) : (
                    <span className="badge badge-success"><CheckCircle2 size={13} /> NOT REACHABLE</span>
                  )}
                </td>
                <td style={{ fontSize: '0.82rem', color: 'var(--text-secondary)' }}>
                  {f.rationale}
                  {f.callSites.length > 0 && (
                    <pre className="code-block" style={{ marginTop: 6 }}>
                      {f.callSites.map(c => `${c.file}:${c.line} -> ${c.snippet}`).join('\n')}
                    </pre>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      {/* Live Reachability Sandbox */}
      <div className="card">
        <h3 className="card-title">
          <Play size={18} color="#a78bfa" /> Live Call-Graph Reachability Sandbox
        </h3>
        <form onSubmit={runCustomAnalysis} style={{ display: 'grid', gap: 12 }}>
          <div className="grid-2">
            <div>
              <label style={{ fontSize: '0.78rem', color: 'var(--text-muted)' }}>Package Name</label>
              <input className="input" value={packageName} onChange={e => setPackageName(e.target.value)} />
            </div>
            <div>
              <label style={{ fontSize: '0.78rem', color: 'var(--text-muted)' }}>Vulnerable Function / Symbol</label>
              <input className="input" value={vulnerableSymbol} onChange={e => setVulnerableSymbol(e.target.value)} />
            </div>
          </div>
          <div>
            <label style={{ fontSize: '0.78rem', color: 'var(--text-muted)' }}>Service Source Code (JS/TS)</label>
            <textarea
              className="textarea"
              rows={6}
              value={sourceCode}
              onChange={e => setSourceCode(e.target.value)}
            />
          </div>
          <div style={{ display: 'flex', gap: 10 }}>
            <button type="submit" className="btn btn-primary">Analyze Reachability</button>
            <button
              type="button"
              className="btn"
              onClick={() => setSourceCode(`import _ from 'lodash';\n\nexport function renderHtml(tpl, data) {\n  return _.template(tpl)(data);\n}`)}
            >
              Load Vulnerable Example (_.template)
            </button>
          </div>
        </form>

        {customResult && (
          <div style={{ marginTop: 14, paddingTop: 14, borderTop: '1px solid var(--border)' }}>
            <span className={`badge ${customResult.reachable ? 'badge-danger' : 'badge-success'}`}>
              {customResult.status}
            </span>
            <p style={{ margin: '8px 0 0', fontSize: '0.86rem' }}>{customResult.rationale}</p>
          </div>
        )}
      </div>
    </div>
  );
}
