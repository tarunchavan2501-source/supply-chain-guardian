import React, { useState, useEffect } from 'react';
import { FileCode, GitCompare, PlayCircle, CheckCircle2, AlertTriangle, ChevronDown, ChevronUp } from 'lucide-react';

const RULE_EXAMPLES = [
  'Block any GPL package in the payments service',
  'Require trust score >= 70 for auth-gateway',
  'Block typosquatting packages across all services'
];

export default function SimpleRulesAndDiffTab({ onUpdate }) {
  // Plain-English Rule state
  const [ruleText, setRuleText] = useState(RULE_EXAMPLES[0]);
  const [compiled, setCompiled] = useState(null);
  const [dryRun, setDryRun] = useState(null);
  const [showRego, setShowRego] = useState(false);
  const [ruleSaved, setRuleSaved] = useState('');

  // Old vs New Update Diff state
  const [diffPkg, setDiffPkg] = useState('event-stream-helper');
  const [diffData, setDiffData] = useState(null);
  const [showCodeDiff, setShowCodeDiff] = useState(false);

  useEffect(() => {
    fetch(`/api/behavioral-diff/samples/${diffPkg}`).then(r => r.json()).then(setDiffData);
  }, [diffPkg]);

  async function testRule(e) {
    if (e) e.preventDefault();
    setRuleSaved('');
    const res = await fetch('/api/policies/compile', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ naturalLanguage: ruleText })
    });
    const data = await res.json();
    setCompiled(data.compiled);
    setDryRun(data.dryRun);
  }

  async function activateRule() {
    if (!compiled) return;
    await fetch('/api/policies/approve', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ compiled })
    });
    setRuleSaved('Rule is now active and protecting your apps.');
    if (onUpdate) onUpdate();
  }

  return (
    <div style={{ display: 'grid', gap: 18 }}>
      <div className="page-header" style={{ marginBottom: 0 }}>
        <div>
          <h1 className="page-title">Rules & Update Inspector</h1>
          <p className="page-sub">
            Write security rules in plain English (and test them safely first), or inspect what changed inside a package update.
          </p>
        </div>
      </div>

      <div className="grid-2">
        {/* Left: Plain-English Rule Builder */}
        <div className="card">
          <h3 className="card-title">
            <FileCode size={18} color="var(--accent)" /> Write a Rule in Plain English
          </h3>
          <div className="pill-list" style={{ marginBottom: 10 }}>
            {RULE_EXAMPLES.map((ex, i) => (
              <button key={i} className="btn" style={{ fontSize: '0.76rem' }} onClick={() => setRuleText(ex)}>
                {ex}
              </button>
            ))}
          </div>

          <form onSubmit={testRule} style={{ display: 'grid', gap: 10 }}>
            <input
              className="input"
              value={ruleText}
              onChange={e => setRuleText(e.target.value)}
              placeholder="e.g. Block any GPL package in payments"
            />
            <button type="submit" className="btn btn-primary">
              <PlayCircle size={15} /> Test Rule on Past 30 Days
            </button>
          </form>

          {dryRun && compiled && (
            <div style={{ marginTop: 14, paddingTop: 14, borderTop: '1px solid var(--border)', display: 'grid', gap: 10 }}>
              <div style={{ padding: 12, borderRadius: 8, background: 'var(--bg-subtle)' }}>
                <div style={{ fontWeight: 600, fontSize: '0.88rem' }}>
                  Dry-Run Result: Would block {dryRun.wouldBlockCount} out of {dryRun.totalPrsReplayed} recent updates
                </div>
                <div style={{ fontSize: '0.8rem', color: 'var(--text-muted)', marginTop: 4 }}>
                  {dryRun.results.filter(r => r.wouldBlock).map(r => `• PR #${r.prNumber} (${r.repo}): ${r.reasons[0]}`).join('\n') || 'Zero developer workflow breakage.'}
                </div>
              </div>

              <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
                <button className="btn btn-success" onClick={activateRule}>
                  <CheckCircle2 size={14} /> Turn Rule On
                </button>
                <button className="btn" onClick={() => setShowRego(s => !s)}>
                  {showRego ? <ChevronUp size={14} /> : <ChevronDown size={14} />}
                  {showRego ? 'Hide OPA/Rego Code' : 'View Generated OPA/Rego'}
                </button>
              </div>
              {ruleSaved && <div style={{ fontSize: '0.82rem', color: 'var(--success)' }}>{ruleSaved}</div>}
              {showRego && <pre className="code-block">{compiled.rego}</pre>}
            </div>
          )}
        </div>

        {/* Right: Old vs New Update Behavioral Diff */}
        <div className="card">
          <h3 className="card-title">
            <GitCompare size={18} color="var(--purple)" /> What Changed in This Update?
          </h3>
          <div className="pill-list" style={{ marginBottom: 12 }}>
            <button
              className={`btn ${diffPkg === 'event-stream-helper' ? 'btn-primary' : ''}`}
              onClick={() => setDiffPkg('event-stream-helper')}
            >
              Suspicious Update (2.1.0 → 2.1.1)
            </button>
            <button
              className={`btn ${diffPkg === 'axios' ? 'btn-primary' : ''}`}
              onClick={() => setDiffPkg('axios')}
            >
              Safe Update (1.7.6 → 1.7.7)
            </button>
          </div>

          {diffData && (
            <div style={{ display: 'grid', gap: 10 }}>
              <div style={{ padding: 12, borderRadius: 8, background: 'var(--bg-subtle)', borderLeft: `4px solid ${diffData.newBehaviors.length > 0 ? 'var(--danger)' : 'var(--success)'}` }}>
                <div style={{ fontWeight: 700, display: 'flex', alignItems: 'center', gap: 6, marginBottom: 4 }}>
                  {diffData.newBehaviors.length > 0 ? (
                    <><AlertTriangle size={16} color="var(--danger)" /> Dangerous New Behavior Found</>
                  ) : (
                    <><CheckCircle2 size={16} color="var(--success)" /> Clean Update — No Hidden Behavior</>
                  )}
                </div>
                <div style={{ fontSize: '0.83rem', color: 'var(--text-secondary)' }}>{diffData.summary}</div>
              </div>

              {diffData.newBehaviors.length > 0 && (
                <div style={{ display: 'grid', gap: 6 }}>
                  {diffData.newBehaviors.slice(0, 4).map((b, i) => (
                    <div key={i} style={{ fontSize: '0.81rem', padding: '7px 10px', borderRadius: 6, background: 'var(--danger-soft)', color: 'var(--danger)' }}>
                      <strong>{b.category}:</strong> {b.description}
                    </div>
                  ))}
                </div>
              )}

              <button className="btn" onClick={() => setShowCodeDiff(s => !s)}>
                {showCodeDiff ? <ChevronUp size={14} /> : <ChevronDown size={14} />}
                {showCodeDiff ? 'Hide Old vs New Code' : 'Compare Old vs New Code'}
              </button>

              {showCodeDiff && (
                <div style={{ display: 'grid', gap: 8 }}>
                  <pre className="code-block">{diffData.vNPlus1Code}</pre>
                </div>
              )}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
