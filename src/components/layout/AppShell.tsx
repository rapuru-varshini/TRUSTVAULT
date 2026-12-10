import React, { useState } from 'react';
import {
  FileText,
  History,
  LayoutDashboard,
  LogOut,
  Menu,
  Share2,
  Shield,
  Upload,
  UserCheck,
  Users,
  X,
} from 'lucide-react';
import { useAuth } from '../../context/AuthContext';
import { NavPage } from '../../types/trustvault';
import { AlertBanner } from '../ui/AlertBanner';

interface AppShellProps {
  activePage: NavPage;
  onNavigate: (page: NavPage) => void;
  onOpenUpload: () => void;
  children: React.ReactNode;
}

const NAV_ITEMS: { id: NavPage; label: string; icon: React.ComponentType<{ className?: string }> }[] = [
  { id: 'dashboard', label: 'Dashboard', icon: LayoutDashboard },
  { id: 'my-documents', label: 'My Documents', icon: FileText },
  { id: 'shared-with-me', label: 'Shared With Me', icon: Users },
  { id: 'sharing', label: 'Sharing Management', icon: Share2 },
  { id: 'audit-trail', label: 'Audit Trail', icon: History },
  { id: 'profile', label: 'Profile', icon: UserCheck },
];

const PAGE_TITLES: Record<NavPage, string> = {
  dashboard: 'Dashboard',
  'my-documents': 'My Documents',
  'shared-with-me': 'Shared With Me',
  sharing: 'Sharing Management',
  'audit-trail': 'Audit Trail',
  profile: 'Profile',
};

export function AppShell({
  activePage,
  onNavigate,
  onOpenUpload,
  children,
}: AppShellProps) {
  const {
    user,
    userProfile,
    loginAuditWarning,
    dismissLoginAuditWarning,
    logout,
    resendVerification,
    refreshVerification,
  } = useAuth();
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [verifyBusy, setVerifyBusy] = useState(false);
  const [verifyFeedback, setVerifyFeedback] = useState<string | null>(null);

  const displayName = userProfile?.fullName || user?.displayName || 'TrustVault User';
  const email = user?.email || '';

  const handleNavClick = (page: NavPage) => {
    onNavigate(page);
    setMobileMenuOpen(false);
  };

  const handleResend = async () => {
    setVerifyBusy(true);
    setVerifyFeedback(null);
    try {
      await resendVerification();
      setVerifyFeedback('Verification email sent. Open the link in your inbox, then click Refresh Status.');
    } catch (err) {
      setVerifyFeedback(err instanceof Error ? err.message : 'Unable to send verification email.');
    } finally {
      setVerifyBusy(false);
    }
  };

  const handleRefresh = async () => {
    setVerifyBusy(true);
    setVerifyFeedback(null);
    try {
      const verified = await refreshVerification();
      if (!verified) {
        setVerifyFeedback('Email is still unverified. Please complete verification via your inbox link.');
      }
    } catch (err) {
      setVerifyFeedback(err instanceof Error ? err.message : 'Unable to refresh verification status.');
    } finally {
      setVerifyBusy(false);
    }
  };

  const sidebarContent = (
    <div className="flex flex-col h-full bg-[#0B162C] text-slate-100">
      <div className="h-16 px-6 flex items-center justify-between border-b border-slate-800/80 shrink-0">
        <button
          type="button"
          onClick={() => handleNavClick('dashboard')}
          className="flex items-center gap-2.5 text-left focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-blue-400 rounded"
        >
          <div className="w-8 h-8 rounded-md bg-blue-600 flex items-center justify-center shrink-0">
            <Shield className="w-4 h-4 text-white" aria-hidden="true" />
          </div>
          <span className="text-lg font-bold tracking-tight text-white whitespace-nowrap">
            TrustVault
          </span>
        </button>
        <button
          type="button"
          onClick={() => setMobileMenuOpen(false)}
          aria-label="Close navigation menu"
          className="lg:hidden p-1.5 text-slate-400 hover:text-white rounded"
        >
          <X className="w-5 h-5" />
        </button>
      </div>

      <nav className="flex-1 px-3 py-5 space-y-1 overflow-y-auto" aria-label="Primary navigation">
        {NAV_ITEMS.map((item) => {
          const Icon = item.icon;
          const isActive = activePage === item.id;
          return (
            <button
              key={item.id}
              type="button"
              onClick={() => handleNavClick(item.id)}
              aria-current={isActive ? 'page' : undefined}
              className={`w-full flex items-center gap-3 px-3 py-2.5 rounded-md text-sm font-medium transition-colors whitespace-nowrap focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-blue-400 ${
                isActive
                  ? 'bg-blue-600 text-white'
                  : 'text-slate-300 hover:text-white hover:bg-slate-800/70'
              }`}
            >
              <Icon className="w-4 h-4 shrink-0" aria-hidden="true" />
              <span className="truncate">{item.label}</span>
            </button>
          );
        })}
      </nav>

      <div className="p-4 border-t border-slate-800/80 shrink-0">
        <div className="px-2 py-2">
          <p className="text-sm font-medium text-white truncate">{displayName}</p>
          <p className="text-xs text-slate-400 truncate mt-0.5">{email}</p>
        </div>
        <button
          type="button"
          onClick={() => void logout()}
          className="mt-2 w-full flex items-center gap-2.5 px-3 py-2 text-sm font-medium text-slate-300 hover:text-white hover:bg-slate-800/70 rounded-md transition-colors whitespace-nowrap focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-blue-400"
        >
          <LogOut className="w-4 h-4 shrink-0" aria-hidden="true" />
          <span>Sign Out</span>
        </button>
      </div>
    </div>
  );

  return (
    <div className="min-h-screen bg-slate-50 flex">
      {/* Desktop Sidebar */}
      <aside className="hidden lg:block w-64 shrink-0 sticky top-0 h-screen">
        {sidebarContent}
      </aside>

      {/* Mobile Drawer */}
      {mobileMenuOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex">
          <div
            className="fixed inset-0 bg-slate-950/60"
            aria-hidden="true"
            onClick={() => setMobileMenuOpen(false)}
          />
          <aside className="relative z-10 w-64 max-w-[85vw] h-full">
            {sidebarContent}
          </aside>
        </div>
      )}

      {/* Main Content Area */}
      <div className="flex-1 min-w-0 flex flex-col">
        <header className="h-16 bg-white border-b border-slate-200 px-4 sm:px-8 flex items-center justify-between gap-4 sticky top-0 z-30">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileMenuOpen(true)}
              aria-label="Open navigation menu"
              className="lg:hidden p-2 -ml-2 text-slate-600 hover:text-slate-900 rounded-md focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-blue-600"
            >
              <Menu className="w-5 h-5" />
            </button>
            <div className="flex items-center gap-2 text-sm min-w-0">
              <span className="text-slate-500 hidden sm:inline whitespace-nowrap">TrustVault</span>
              <span className="text-slate-300 hidden sm:inline" aria-hidden="true">/</span>
              <h1 className="text-base font-semibold text-slate-900 truncate">
                {PAGE_TITLES[activePage]}
              </h1>
            </div>
          </div>

          <div className="flex items-center gap-3 shrink-0">
            <button
              type="button"
              onClick={onOpenUpload}
              className="inline-flex items-center gap-2 px-4 py-2 text-xs sm:text-sm font-medium text-white bg-blue-600 hover:bg-blue-700 rounded-md transition-colors whitespace-nowrap shrink-0 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-blue-600"
            >
              <Upload className="w-4 h-4 shrink-0" aria-hidden="true" />
              <span>Upload Document</span>
            </button>
          </div>
        </header>

        <main className="flex-1 p-4 sm:p-8 max-w-7xl w-full mx-auto space-y-6">
          {user && !user.emailVerified && (
            <div className="space-y-2">
              <AlertBanner
                variant="warning"
                title="Email Verification Required for Protected Vault Data"
                message={
                  verifyFeedback ||
                  'Firestore security rules require a verified email address before reading or writing protected documents, share permissions, and audit records.'
                }
                actionLabel="Resend Verification Email"
                onAction={() => void handleResend()}
                actionLoading={verifyBusy}
              />
              <div className="flex justify-end">
                <button
                  type="button"
                  onClick={() => void handleRefresh()}
                  disabled={verifyBusy}
                  className="text-xs font-medium text-blue-700 hover:text-blue-800 underline underline-offset-2 disabled:opacity-60"
                >
                  I have verified my email — refresh status
                </button>
              </div>
            </div>
          )}

          {loginAuditWarning && (
            <AlertBanner
              variant="warning"
              title="LOGIN Audit Event Not Recorded"
              message={loginAuditWarning}
              onDismiss={dismissLoginAuditWarning}
            />
          )}

          {children}
        </main>
      </div>
    </div>
  );
}
