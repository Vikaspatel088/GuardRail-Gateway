import React, { useState, useEffect } from 'react';
import { AuthProvider, useAuth } from './context/AuthContext';
import { OverviewView } from './components/OverviewView';
import { LiveTrafficView } from './components/LiveTrafficView';
import { KeysView } from './components/KeysView';
import { PlaygroundView } from './components/PlaygroundView';
import { PolicyView } from './components/PolicyView';
import { Activity, Key, Shield, LogOut, LayoutDashboard, Sliders, PlayCircle, Command, HelpCircle } from 'lucide-react';

const DashboardContent: React.FC = () => {
  const { adminToken, setAdminToken, logout } = useAuth();
  const [tokenInput, setTokenInput] = useState('');
  const [authError, setAuthError] = useState<string | null>(null);
  const [isAuthenticating, setIsAuthenticating] = useState(false);
  const [activeTab, setActiveTab] = useState<'overview' | 'traffic' | 'keys' | 'playground' | 'policy'>('overview');
  const [isCommandOpen, setIsCommandOpen] = useState(false);
  const [commandQuery, setCommandQuery] = useState('');
  const [isHelpOpen, setIsHelpOpen] = useState(false);

  // Keyboard shortcut listener for Cmd/Ctrl+K, ?, and Escape
  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setCommandQuery('');
        setIsCommandOpen((prev) => !prev);
      }
      if (e.key === '?' && !['INPUT', 'TEXTAREA'].includes((e.target as HTMLElement).tagName)) {
        e.preventDefault();
        setIsHelpOpen((prev) => !prev);
      }
      if (e.key === 'Escape') {
        setIsCommandOpen(false);
        setIsHelpOpen(false);
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, []);

  const handleLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    const candidate = tokenInput.trim();
    if (!candidate) return;
    setIsAuthenticating(true);
    setAuthError(null);
    try {
      const resp = await fetch('/admin/stats', {
        headers: { Authorization: `Bearer ${candidate}` },
      });
      if (resp.status === 401 || resp.status === 403) {
        setAuthError('Invalid admin token. Please check ADMIN_TOKEN and try again.');
        return;
      }
      if (!resp.ok) {
        setAuthError(`Gateway returned HTTP ${resp.status} while validating admin session.`);
        return;
      }
      setAdminToken(candidate);
    } catch {
      setAuthError('Unable to reach gateway to verify admin token.');
    } finally {
      setIsAuthenticating(false);
    }
  };

  if (!adminToken) {
    return (
      <div className="min-h-screen bg-gray-950 flex items-center justify-center p-4">
        <div className="bg-gray-900 border border-gray-800 max-w-md w-full p-8 rounded-2xl shadow-2xl space-y-6">
          <div className="flex items-center gap-3">
            <div className="p-2.5 bg-emerald-500/10 border border-emerald-500/20 rounded-xl text-emerald-400">
              <Shield className="w-6 h-6" />
            </div>
            <div>
              <h1 className="text-xl font-bold text-gray-100">GuardRail Gateway</h1>
              <p className="text-xs text-gray-400">Admin Operations Console</p>
            </div>
          </div>

          <form onSubmit={handleLogin} className="space-y-4">
            <div>
              <label className="block text-xs font-medium text-gray-400 mb-1">
                Admin Bearer Secret
              </label>
              <input
                type="password"
                required
                value={tokenInput}
                onChange={(e) => {
                  setTokenInput(e.target.value);
                  if (authError) setAuthError(null);
                }}
                placeholder="Enter ADMIN_TOKEN..."
                className="w-full bg-gray-950 border border-gray-800 rounded-lg px-3 py-2 text-sm text-gray-200 focus:outline-none focus:ring-1 focus:ring-emerald-500"
              />
            </div>
            {authError && (
              <div role="alert" className="text-xs text-rose-400 bg-rose-950/60 border border-rose-800 rounded-lg px-3 py-2">
                {authError}
              </div>
            )}
            <p className="text-[11px] text-gray-500 leading-relaxed">
              Token is maintained in React component memory and never persisted to localStorage or cookies.
            </p>
            <button
              type="submit"
              disabled={isAuthenticating}
              className="w-full py-2.5 bg-emerald-600 hover:bg-emerald-500 text-white rounded-lg font-medium text-sm transition-colors shadow-lg disabled:opacity-50"
            >
              {isAuthenticating ? 'Verifying...' : 'Authenticate Session'}
            </button>
          </form>
        </div>
      </div>
    );
  }

  return (
    <div className="min-h-screen bg-gray-950 flex flex-col font-sans">
      {/* Top Navbar */}
      <header className="border-b border-gray-800 bg-gray-900/60 backdrop-blur px-6 py-3 flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-4 md:gap-6">
          <div className="flex items-center gap-2">
            <Shield className="w-5 h-5 text-emerald-400" />
            <span className="font-bold text-sm tracking-wide text-gray-100">GUARDRAIL</span>
          </div>

          <nav className="flex flex-wrap items-center gap-1.5">
            <button
              onClick={() => setActiveTab('overview')}
              className={`flex items-center gap-2 px-3 py-1.5 rounded-lg text-xs font-medium transition-colors ${
                activeTab === 'overview'
                  ? 'bg-gray-800 text-emerald-400 border border-gray-700'
                  : 'text-gray-400 hover:text-gray-200'
              }`}
            >
              <LayoutDashboard className="w-3.5 h-3.5" /> Overview
            </button>
            <button
              onClick={() => setActiveTab('traffic')}
              className={`flex items-center gap-2 px-3 py-1.5 rounded-lg text-xs font-medium transition-colors ${
                activeTab === 'traffic'
                  ? 'bg-gray-800 text-emerald-400 border border-gray-700'
                  : 'text-gray-400 hover:text-gray-200'
              }`}
            >
              <Activity className="w-3.5 h-3.5" /> Live Traffic
            </button>
            <button
              onClick={() => setActiveTab('playground')}
              className={`flex items-center gap-2 px-3 py-1.5 rounded-lg text-xs font-medium transition-colors ${
                activeTab === 'playground'
                  ? 'bg-gray-800 text-emerald-400 border border-gray-700'
                  : 'text-gray-400 hover:text-gray-200'
              }`}
            >
              <PlayCircle className="w-3.5 h-3.5" /> Playground
            </button>
            <button
              onClick={() => setActiveTab('policy')}
              className={`flex items-center gap-2 px-3 py-1.5 rounded-lg text-xs font-medium transition-colors ${
                activeTab === 'policy'
                  ? 'bg-gray-800 text-emerald-400 border border-gray-700'
                  : 'text-gray-400 hover:text-gray-200'
              }`}
            >
              <Sliders className="w-3.5 h-3.5" /> Policy
            </button>
            <button
              onClick={() => setActiveTab('keys')}
              className={`flex items-center gap-2 px-3 py-1.5 rounded-lg text-xs font-medium transition-colors ${
                activeTab === 'keys'
                  ? 'bg-gray-800 text-emerald-400 border border-gray-700'
                  : 'text-gray-400 hover:text-gray-200'
              }`}
            >
              <Key className="w-3.5 h-3.5" /> API Keys
            </button>
          </nav>
        </div>

        <div className="flex items-center gap-3">
          <button
            onClick={() => setIsCommandOpen(true)}
            className="flex items-center gap-1.5 px-2.5 py-1 rounded bg-gray-950 border border-gray-800 text-[11px] text-gray-400 hover:text-gray-200"
          >
            <Command className="w-3 h-3" />
            <span>Cmd+K</span>
          </button>
          <button
            onClick={() => setIsHelpOpen(true)}
            className="text-gray-400 hover:text-gray-200"
          >
            <HelpCircle className="w-4 h-4" />
          </button>
          <button
            onClick={logout}
            className="flex items-center gap-1.5 text-xs text-gray-400 hover:text-rose-400 transition-colors ml-2"
          >
            <LogOut className="w-3.5 h-3.5" /> End Session
          </button>
        </div>
      </header>

      {/* Main Content Pane */}
      <main className="flex-1 p-6 max-w-7xl w-full mx-auto">
        {activeTab === 'overview' && <OverviewView />}
        {activeTab === 'traffic' && <LiveTrafficView />}
        {activeTab === 'playground' && <PlaygroundView />}
        {activeTab === 'policy' && <PolicyView />}
        {activeTab === 'keys' && <KeysView />}
      </main>

      {/* Command Palette Modal */}
      {isCommandOpen && (
        <div
          onClick={() => setIsCommandOpen(false)}
          className="fixed inset-0 bg-black/70 backdrop-blur-sm flex items-start justify-center pt-24 z-50 p-4"
        >
          <div
            onClick={(e) => e.stopPropagation()}
            className="bg-gray-900 border border-gray-800 max-w-lg w-full rounded-2xl shadow-2xl p-4 space-y-3"
          >
            <input
              type="text"
              autoFocus
              value={commandQuery}
              onChange={(e) => setCommandQuery(e.target.value)}
              placeholder="Type a command or jump to page..."
              className="w-full bg-gray-950 border border-gray-800 rounded-lg px-4 py-2 text-sm text-gray-200 focus:outline-none"
            />
            <div className="divide-y divide-gray-800/60 text-xs text-gray-300">
              {(
                [
                  { id: 'overview', label: 'Go to Overview Dashboard' },
                  { id: 'traffic', label: 'Go to Live Traffic Feed' },
                  { id: 'playground', label: 'Go to Inspection Playground' },
                  { id: 'policy', label: 'Go to Policy Engine' },
                  { id: 'keys', label: 'Go to API Key Management' },
                ] as const
              )
                .filter((item) =>
                  item.label.toLowerCase().includes(commandQuery.trim().toLowerCase())
                )
                .map((item) => (
                  <div
                    key={item.id}
                    onClick={() => {
                      setActiveTab(item.id);
                      setIsCommandOpen(false);
                    }}
                    className="py-2.5 px-2 hover:bg-gray-800 rounded cursor-pointer"
                  >
                    {item.label}
                  </div>
                ))}
            </div>
          </div>
        </div>
      )}

      {/* Shortcuts Help Modal */}
      {isHelpOpen && (
        <div
          onClick={() => setIsHelpOpen(false)}
          className="fixed inset-0 bg-black/70 backdrop-blur-sm flex items-center justify-center z-50 p-4"
        >
          <div
            onClick={(e) => e.stopPropagation()}
            className="bg-gray-900 border border-gray-800 max-w-sm w-full rounded-2xl shadow-2xl p-6 space-y-4"
          >
            <h3 className="text-sm font-bold uppercase tracking-wider text-gray-100">Keyboard Shortcuts</h3>
            <div className="space-y-2 text-xs text-gray-300">
              <div className="flex justify-between">
                <span>Open Command Palette</span>
                <kbd className="bg-gray-950 px-1.5 py-0.5 rounded border border-gray-800">Cmd/Ctrl + K</kbd>
              </div>
              <div className="flex justify-between">
                <span>Open Shortcuts Sheet</span>
                <kbd className="bg-gray-950 px-1.5 py-0.5 rounded border border-gray-800">?</kbd>
              </div>
            </div>
            <button
              onClick={() => setIsHelpOpen(false)}
              className="w-full py-2 bg-gray-800 hover:bg-gray-700 text-xs font-medium rounded-lg text-gray-200"
            >
              Close
            </button>
          </div>
        </div>
      )}
    </div>
  );
};

export const App: React.FC = () => {
  return (
    <AuthProvider>
      <DashboardContent />
    </AuthProvider>
  );
};

export default App;
