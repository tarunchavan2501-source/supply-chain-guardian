import React, { useState, useEffect, useCallback } from 'react';
import {
  ShieldCheck, FolderGit2, SlidersHorizontal, BarChart3,
  Laptop, Smartphone, Languages, Sun, Moon
} from 'lucide-react';
import SimpleHomeTab from './components/SimpleHomeTab';
import SimpleAppsTab from './components/SimpleAppsTab';
import SimpleRulesAndDiffTab from './components/SimpleRulesAndDiffTab';
import SimpleImpactAndAuditTab from './components/SimpleImpactAndAuditTab';

const TABS = [
  { id: 'home', short: 'Check', label: '1. Check a Package', icon: ShieldCheck },
  { id: 'apps', short: 'Apps', label: '2. My Apps', icon: FolderGit2 },
  { id: 'rules', short: 'Rules', label: '3. Rules & Updates', icon: SlidersHorizontal },
  { id: 'impact', short: 'Impact', label: '4. Impact & Audit', icon: BarChart3 }
];

export default function App() {
  const [activeTab, setActiveTab] = useState('home');
  const [dashboard, setDashboard] = useState(null);
  const [viewportMode, setViewportMode] = useState('laptop');
  const [lang, setLang] = useState('en');
  const [theme, setTheme] = useState('light'); // Default to clean, easy-to-read Light theme!

  useEffect(() => {
    document.documentElement.setAttribute('data-theme', theme);
  }, [theme]);

  const loadDashboard = useCallback(async () => {
    try {
      const res = await fetch('/api/dashboard');
      setDashboard(await res.json());
    } catch (err) {
      console.error('Failed to load dashboard:', err);
    }
  }, []);

  useEffect(() => {
    loadDashboard();
  }, [loadDashboard]);

  return (
    <div>
      {/* Clean Top Bar */}
      <header className="top-toolbar">
        <div className="toolbar-group">
          <div className="brand" style={{ padding: 0 }}>
            <div className="brand-icon" style={{ width: 28, height: 28, borderRadius: 7 }}>
              <ShieldCheck size={16} />
            </div>
            <span className="brand-title">AegisChain</span>
          </div>
          <span className="badge badge-india">India · CERT-In & RBI Ready</span>
        </div>

        <div className="toolbar-group">
          <div className="segmented-control">
            <button className={`seg-btn ${lang === 'en' ? 'active' : ''}`} onClick={() => setLang('en')}>
              <Languages size={13} /> English
            </button>
            <button className={`seg-btn ${lang === 'hinglish' ? 'active' : ''}`} onClick={() => setLang('hinglish')}>
              Hinglish
            </button>
          </div>

          <div className="segmented-control">
            <button className={`seg-btn ${theme === 'light' ? 'active' : ''}`} onClick={() => setTheme('light')}>
              <Sun size={13} /> Light
            </button>
            <button className={`seg-btn ${theme === 'dark' ? 'active' : ''}`} onClick={() => setTheme('dark')}>
              <Moon size={13} /> Dark
            </button>
          </div>

          <div className="segmented-control">
            <button className={`seg-btn ${viewportMode === 'laptop' ? 'active' : ''}`} onClick={() => setViewportMode('laptop')}>
              <Laptop size={13} /> Laptop
            </button>
            <button className={`seg-btn ${viewportMode === 'phone' ? 'active' : ''}`} onClick={() => setViewportMode('phone')}>
              <Smartphone size={13} /> Phone
            </button>
          </div>
        </div>
      </header>

      <div className="viewport-stage">
        <div className={`app-shell ${viewportMode === 'phone' ? 'phone-sim' : ''}`}>
          <aside className="sidebar">
            <div style={{ fontSize: '0.72rem', fontWeight: 700, textTransform: 'uppercase', letterSpacing: '0.06em', color: 'var(--text-muted)', padding: '0 10px' }}>
              Navigation
            </div>
            <nav className="nav-list">
              {TABS.map(tab => {
                const Icon = tab.icon;
                return (
                  <button
                    key={tab.id}
                    className={`nav-btn ${activeTab === tab.id ? 'active' : ''}`}
                    onClick={() => setActiveTab(tab.id)}
                  >
                    <Icon size={16} />
                    <span>{tab.label}</span>
                  </button>
                );
              })}
            </nav>

            <div style={{ marginTop: 'auto', padding: 14, borderRadius: 10, background: 'var(--bg-subtle)', border: '1px solid var(--border)', fontSize: '0.78rem', color: 'var(--text-muted)' }}>
              <div style={{ fontWeight: 600, color: 'var(--text)', marginBottom: 4 }}>What AegisChain Does</div>
              <div>Checks every third-party package before it enters your app — in plain English.</div>
            </div>
          </aside>

          <main className="main-content" key={activeTab}>
            <div className="animate-enter">
              {activeTab === 'home' && (
                <SimpleHomeTab dashboard={dashboard} onUpdate={loadDashboard} lang={lang} />
              )}
              {activeTab === 'apps' && (
                <SimpleAppsTab dashboard={dashboard} onUpdate={loadDashboard} />
              )}
              {activeTab === 'rules' && (
                <SimpleRulesAndDiffTab onUpdate={loadDashboard} />
              )}
              {activeTab === 'impact' && (
                <SimpleImpactAndAuditTab onUpdate={loadDashboard} />
              )}
            </div>
          </main>

          <nav className="mobile-bottom-nav">
            {TABS.map(tab => {
              const Icon = tab.icon;
              return (
                <button
                  key={tab.id}
                  className={`mobile-nav-item ${activeTab === tab.id ? 'active' : ''}`}
                  onClick={() => setActiveTab(tab.id)}
                >
                  <Icon size={16} />
                  <span>{tab.short}</span>
                </button>
              );
            })}
          </nav>
        </div>
      </div>
    </div>
  );
}
