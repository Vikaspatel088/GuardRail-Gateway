import React, { useState, useEffect } from 'react';
import { AuthProvider, useAuth } from './context/AuthContext';
import { ThemeProvider, useTheme } from './context/ThemeContext';
import { ToastProvider, useToast } from './context/ToastContext';
import { OverviewView } from './components/OverviewView';
import { LiveTrafficView } from './components/LiveTrafficView';
import { KeysView } from './components/KeysView';
import { PlaygroundView } from './components/PlaygroundView';
import { PolicyView } from './components/PolicyView';
import { AlertBanner } from './components/ui/Primitives';
import {
  Activity,
  Key,
  Shield,
  LogOut,
  LayoutDashboard,
  Sliders,
  PlayCircle,
  Command,
  HelpCircle,
  Sun,
  Moon,
  Lock,
} from 'lucide-react';

type NavTab = 'overview' | 'traffic' | 'playground' | 'policy' | 'keys';

const NAV_ITEMS: ReadonlyArray<{
  id: NavTab;
  label: string;
  commandLabel: string;
  icon: React.ComponentType<{ className?: string }>;
}> = [
  { id: 'overview', label: 'Overview', commandLabel: 'Go to Overview Dashboard', icon: LayoutDashboard },
  { id: 'traffic', label: 'Live Traffic', commandLabel: 'Go to Live Traffic Feed', icon: Activity },
  { id: 'playground', label: 'Playground', commandLabel: 'Go to Inspection Playground', icon: PlayCircle },
  { id: 'policy', label: 'Policy', commandLabel: 'Go to Policy Engine', icon: Sliders },
  { id: 'keys', label: 'API Keys', commandLabel: 'Go to API Key Management', icon: Key },
];

const DashboardContent: React.FC = () => {
  const { adminToken, setAdminToken, logout } = useAuth();
  const { theme, toggleTheme } = useTheme();
  const { notify } = useToast();
  const [tokenInput, setTokenInput] = useState('');
  const [authError, setAuthError] = useState<string | null>(null);
  const [isAuthenticating, setIsAuthenticating] = useState(false);
  const [activeTab, setActiveTab] = useState<NavTab>('overview');
  const [isCommandOpen, setIsCommandOpen] = useState(false);
  const [commandQuery, setCommandQuery] = useState('');
  const [isHelpOpen, setIsHelpOpen] = useState(false);

  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setCommandQuery('');
        setIsCommandOpen((prev) => !prev);
      }
      if (
        e.key === '?' &&
        !['INPUT', 'TEXTAREA', 'SELECT'].includes((e.target as HTMLElement)?.tagName ?? '')
      ) {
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
    if (!candidate || isAuthenticating) return;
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
      setTokenInput('');
      notify('Admin session authenticated', 'success');
    } catch {
      setAuthError('Unable to reach gateway to verify admin token.');
    } finally {
      setIsAuthenticating(false);
    }
  };

  const handleLogout = () => {
    logout();
    notify('Session ended', 'info');
  };

  if (!adminToken) {
    return (
      <div className="min-h-screen bg-canvas flex flex-col justify-center p-4">
        <div className="max-w-md w-full mx-auto space-y-4">
          <div className="flex justify-end">
            <button
              type="button"
              onClick={toggleTheme}
              aria-label={`Switch to ${theme === 'dark' ? 'light' : 'dark'} theme`}
              className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-md border border-hairline bg-surface text-xs text-secondary hover:text-ink transition-colors"
            >
              {theme === 'dark' ? <Sun className="w-3.5 h-3.5" /> : <Moon className="w-3.5 h-3.5" />}
              <span>{theme === 'dark' ? 'Light theme' : 'Dark theme'}</span>
            </button>
          </div>

          <div className="bg-surface border border-hairline rounded-lg p-7 space-y-6">
            <div className="flex items-start justify-between gap-3 border-b border-hairline pb-5">
              <div className="flex items-center gap-3">
                <div className="p-2.5 rounded-md bg-sage/10 border border-sage/30 text-sage">
                  <Shield className="w-5 h-5" />
                </div>
                <div>
                  <h1 className="text-lg font-semibold tracking-tight text-ink">
                    GuardRail Gateway
                  </h1>
                  <p className="text-xs text-secondary">Security Infrastructure Operations Console</p>
                </div>
              </div>
              <span className="font-mono text-[10px] uppercase tracking-wider px-2 py-0.5 rounded border border-hairline text-muted">
                Admin Auth
              </span>
            </div>

            <form onSubmit={handleLogin} className="space-y-4">
              <div>
                <label
                  htmlFor="adminTokenInput"
                  className="block text-xs font-medium uppercase tracking-[0.06em] text-secondary mb-1.5"
                >
                  Admin Bearer Secret
                </label>
                <input
                  id="adminTokenInput"
                  type="password"
                  required
                  value={tokenInput}
                  onChange={(e) => {
                    setTokenInput(e.target.value);
                    if (authError) setAuthError(null);
                  }}
                  placeholder="Enter ADMIN_TOKEN..."
                  className="w-full bg-sunken border border-hairline rounded-md px-3 py-2 text-sm font-mono text-ink placeholder:text-muted focus:border-sage focus:outline-none"
                />
              </div>

              {authError && <AlertBanner message={authError} variant="error" />}

              <div className="flex items-start gap-2 bg-sunken border border-hairline rounded-md p-3 text-xs text-secondary leading-relaxed">
                <Lock className="w-3.5 h-3.5 text-sage shrink-0 mt-0.5" />
                <span>
                  Token is maintained strictly in React component memory and never persisted to
                  localStorage, sessionStorage, or cookies.
                </span>
              </div>

              <button
                type="submit"
                disabled={isAuthenticating}
                className="w-full py-2.5 px-4 bg-sage hover:opacity-90 text-sage-ink rounded-md font-semibold text-sm transition-opacity disabled:opacity-50"
              >
                {isAuthenticating ? 'Verifying...' : 'Authenticate Session'}
              </button>
            </form>
          </div>
        </div>
      </div>
    );
  }

  return (
    <div className="min-h-screen bg-canvas flex flex-col">
      <a
        href="#main-content"
        className="sr-only focus:not-sr-only focus:fixed focus:top-2 focus:left-2 focus:z-50 focus:bg-sage focus:text-sage-ink focus:px-3 focus:py-1.5 focus:rounded-md focus:text-xs focus:font-semibold"
      >
        Skip to main content
      </a>

      {/* Top Infrastructure Bar */}
      <header className="sticky top-0 z-30 border-b border-hairline bg-surface">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 py-2.5 flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-4 lg:gap-6 min-w-0">
            <div className="flex items-center gap-2.5 shrink-0">
              <div className="p-1.5 rounded bg-sage/10 border border-sage/30 text-sage">
                <Shield className="w-4 h-4" />
              </div>
              <span className="font-semibold text-sm tracking-[0.06em] text-ink whitespace-nowrap">
                GUARDRAIL
              </span>
            </div>

            <nav aria-label="Primary sections" className="flex flex-wrap items-center gap-1">
              {NAV_ITEMS.map(({ id, label, icon: Icon }) => {
                const isActive = activeTab === id;
                return (
                  <button
                    key={id}
                    type="button"
                    aria-current={isActive ? 'page' : undefined}
                    onClick={() => setActiveTab(id)}
                    className={`flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-medium transition-colors whitespace-nowrap ${
                      isActive
                        ? 'bg-elevated text-sage border border-hairline-strong'
                        : 'text-secondary hover:text-ink hover:bg-elevated/50 border border-transparent'
                    }`}
                  >
                    <Icon className="w-3.5 h-3.5" aria-hidden="true" />
                    <span>{label}</span>
                  </button>
                );
              })}
            </nav>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={() => {
                setCommandQuery('');
                setIsCommandOpen(true);
              }}
              aria-label="Open command palette"
              className="flex items-center gap-1.5 px-2.5 py-1 rounded-md bg-sunken border border-hairline text-[11px] font-mono text-secondary hover:text-ink transition-colors whitespace-nowrap"
            >
              <Command className="w-3 h-3" aria-hidden="true" />
              <span>Cmd+K</span>
            </button>
            <button
              type="button"
              onClick={toggleTheme}
              aria-label={`Switch to ${theme === 'dark' ? 'light' : 'dark'} theme`}
              title={`Switch to ${theme === 'dark' ? 'light' : 'dark'} theme`}
              className="p-1.5 rounded-md border border-hairline bg-sunken text-secondary hover:text-ink transition-colors"
            >
              {theme === 'dark' ? (
                <Sun className="w-3.5 h-3.5" aria-hidden="true" />
              ) : (
                <Moon className="w-3.5 h-3.5" aria-hidden="true" />
              )}
            </button>
            <button
              type="button"
              aria-label="Keyboard shortcuts"
              title="Keyboard shortcuts (?)"
              onClick={() => setIsHelpOpen(true)}
              className="p-1.5 rounded-md border border-hairline bg-sunken text-secondary hover:text-ink transition-colors"
            >
              <HelpCircle className="w-3.5 h-3.5" aria-hidden="true" />
            </button>
            <button
              type="button"
              onClick={handleLogout}
              className="flex items-center gap-1.5 px-2.5 py-1.5 rounded-md text-xs font-medium text-secondary hover:text-danger transition-colors whitespace-nowrap"
            >
              <LogOut className="w-3.5 h-3.5" aria-hidden="true" />
              <span>End Session</span>
            </button>
          </div>
        </div>
      </header>

      {/* Main Workspace */}
      <main id="main-content" className="flex-1 p-4 sm:p-6 max-w-7xl w-full mx-auto">
        {activeTab === 'overview' && <OverviewView onNavigate={setActiveTab} />}
        {activeTab === 'traffic' && <LiveTrafficView />}
        {activeTab === 'playground' && <PlaygroundView />}
        {activeTab === 'policy' && <PolicyView />}
        {activeTab === 'keys' && <KeysView />}
      </main>

      {/* Command Palette */}
      {isCommandOpen && (
        <div
          role="dialog"
          aria-modal="true"
          aria-label="Command Palette"
          onClick={() => setIsCommandOpen(false)}
          className="fixed inset-0 bg-black/65 flex items-start justify-center pt-20 z-50 p-4"
        >
          <div
            onClick={(e) => e.stopPropagation()}
            className="bg-surface border border-hairline-strong max-w-lg w-full rounded-lg shadow-2xl p-4 space-y-3"
          >
            <input
              type="text"
              autoFocus
              aria-label="Search navigation commands"
              value={commandQuery}
              onChange={(e) => setCommandQuery(e.target.value)}
              placeholder="Type a command or jump to page..."
              className="w-full bg-sunken border border-hairline rounded-md px-3.5 py-2 text-sm text-ink placeholder:text-muted focus:border-sage focus:outline-none"
            />
            <div className="divide-y divide-hairline text-xs text-ink">
              {NAV_ITEMS.filter((item) =>
                item.commandLabel.toLowerCase().includes(commandQuery.trim().toLowerCase())
              ).map((item) => (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => {
                    setActiveTab(item.id);
                    setIsCommandOpen(false);
                  }}
                  className="w-full text-left py-2.5 px-2.5 hover:bg-elevated rounded transition-colors flex items-center justify-between"
                >
                  <span>{item.commandLabel}</span>
                  <span className="font-mono text-[10px] text-muted uppercase">{item.label}</span>
                </button>
              ))}
            </div>
          </div>
        </div>
      )}

      {/* Keyboard Shortcuts Modal */}
      {isHelpOpen && (
        <div
          role="dialog"
          aria-modal="true"
          aria-label="Keyboard Shortcuts"
          onClick={() => setIsHelpOpen(false)}
          className="fixed inset-0 bg-black/65 flex items-center justify-center z-50 p-4"
        >
          <div
            onClick={(e) => e.stopPropagation()}
            className="bg-surface border border-hairline-strong max-w-sm w-full rounded-lg shadow-2xl p-6 space-y-4"
          >
            <h3 className="text-xs font-semibold uppercase tracking-[0.08em] text-ink">
              Keyboard Shortcuts
            </h3>
            <div className="space-y-2.5 text-xs text-secondary">
              <div className="flex justify-between items-center">
                <span>Open Command Palette</span>
                <kbd className="bg-sunken font-mono text-ink px-2 py-0.5 rounded border border-hairline">
                  Cmd/Ctrl + K
                </kbd>
              </div>
              <div className="flex justify-between items-center">
                <span>Open Shortcuts Sheet</span>
                <kbd className="bg-sunken font-mono text-ink px-2 py-0.5 rounded border border-hairline">
                  ?
                </kbd>
              </div>
              <div className="flex justify-between items-center">
                <span>Dismiss Open Drawer / Modal</span>
                <kbd className="bg-sunken font-mono text-ink px-2 py-0.5 rounded border border-hairline">
                  Esc
                </kbd>
              </div>
            </div>
            <button
              type="button"
              onClick={() => setIsHelpOpen(false)}
              className="w-full py-2 bg-elevated hover:bg-sunken border border-hairline text-xs font-medium rounded-md text-ink transition-colors"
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
    <ThemeProvider>
      <ToastProvider>
        <AuthProvider>
          <DashboardContent />
        </AuthProvider>
      </ToastProvider>
    </ThemeProvider>
  );
};

export default App;
