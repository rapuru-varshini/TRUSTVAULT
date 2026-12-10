import { useEffect, useState } from 'react';
import { Shield } from 'lucide-react';
import { ErrorBoundary } from './components/ErrorBoundary';
import { AppShell } from './components/layout/AppShell';
import { UploadDocumentModal } from './components/modals/UploadDocumentModal';
import { AlertBanner } from './components/ui/AlertBanner';
import { AuthProvider, useAuth } from './context/AuthContext';
import { AuditTrailPage } from './pages/AuditTrailPage';
import { DashboardPage } from './pages/DashboardPage';
import { LoginPage } from './pages/LoginPage';
import { MyDocumentsPage } from './pages/MyDocumentsPage';
import { ProfilePage } from './pages/ProfilePage';
import { RegisterPage } from './pages/RegisterPage';
import { SharedWithMePage } from './pages/SharedWithMePage';
import { SharingManagementPage } from './pages/SharingManagementPage';
import {
  subscribeAuditLogs,
  subscribeOwnedDocuments,
  subscribeSharedWithMe,
  subscribeSharesByOwner,
} from './services/firestoreService';
import {
  AuditLogEntry,
  AuthView,
  DocumentRecord,
  NavPage,
  SharePermission,
} from './types/trustvault';

function AuthenticatedWorkspace() {
  const { user } = useAuth();
  const [activePage, setActivePage] = useState<NavPage>('dashboard');
  const [uploadOpen, setUploadOpen] = useState(false);
  const [preselectedDocId, setPreselectedDocId] = useState<string | null>(null);

  const [ownedDocuments, setOwnedDocuments] = useState<DocumentRecord[]>([]);
  const [sharedWithMe, setSharedWithMe] = useState<SharePermission[]>([]);
  const [sharesByOwner, setSharesByOwner] = useState<SharePermission[]>([]);
  const [auditLogs, setAuditLogs] = useState<AuditLogEntry[]>([]);
  const [dataLoading, setDataLoading] = useState(false);
  const [dataError, setDataError] = useState<string | null>(null);

  const uid = user?.uid || null;
  const email = user?.email || null;
  const emailVerified = Boolean(user?.emailVerified);

  useEffect(() => {
    if (!uid || !email || !emailVerified) {
      setOwnedDocuments([]);
      setSharedWithMe([]);
      setSharesByOwner([]);
      setAuditLogs([]);
      setDataLoading(false);
      return;
    }

    setDataLoading(true);
    setDataError(null);

    let pendingListeners = 4;
    const markLoaded = () => {
      pendingListeners = Math.max(0, pendingListeners - 1);
      if (pendingListeners === 0) setDataLoading(false);
    };

    const handleListenerError = (err: Error) => {
      setDataLoading(false);
      setDataError(err.message);
    };

    const unsubDocs = subscribeOwnedDocuments(
      uid,
      (docs) => {
        setOwnedDocuments(docs);
        markLoaded();
      },
      handleListenerError
    );

    const unsubSharedWithMe = subscribeSharedWithMe(
      email,
      (shares) => {
        setSharedWithMe(shares);
        markLoaded();
      },
      handleListenerError
    );

    const unsubSharesByOwner = subscribeSharesByOwner(
      uid,
      (shares) => {
        setSharesByOwner(shares);
        markLoaded();
      },
      handleListenerError
    );

    const unsubAudit = subscribeAuditLogs(
      uid,
      (logs) => {
        setAuditLogs(logs);
        markLoaded();
      },
      handleListenerError
    );

    return () => {
      unsubDocs();
      unsubSharedWithMe();
      unsubSharesByOwner();
      unsubAudit();
    };
  }, [uid, email, emailVerified]);

  const handleShareDocument = (documentId: string) => {
    setPreselectedDocId(documentId);
    setActivePage('sharing');
  };

  return (
    <AppShell
      activePage={activePage}
      onNavigate={(page) => {
        if (page !== 'sharing') setPreselectedDocId(null);
        setActivePage(page);
      }}
      onOpenUpload={() => setUploadOpen(true)}
    >
      {dataError && (
        <AlertBanner
          variant="error"
          title="Firestore Query Error"
          message={dataError}
          onDismiss={() => setDataError(null)}
        />
      )}

      {activePage === 'dashboard' && (
        <DashboardPage
          ownedDocuments={ownedDocuments}
          sharedWithMe={sharedWithMe}
          sharesByOwner={sharesByOwner}
          auditLogs={auditLogs}
          loading={dataLoading}
          emailVerified={emailVerified}
          onNavigate={setActivePage}
          onOpenUpload={() => setUploadOpen(true)}
        />
      )}

      {activePage === 'my-documents' && (
        <MyDocumentsPage
          documents={ownedDocuments}
          loading={dataLoading}
          emailVerified={emailVerified}
          onOpenUpload={() => setUploadOpen(true)}
          onShareDocument={handleShareDocument}
        />
      )}

      {activePage === 'shared-with-me' && (
        <SharedWithMePage
          shares={sharedWithMe}
          loading={dataLoading}
          emailVerified={emailVerified}
        />
      )}

      {activePage === 'sharing' && (
        <SharingManagementPage
          ownedDocuments={ownedDocuments}
          sharesByOwner={sharesByOwner}
          loading={dataLoading}
          emailVerified={emailVerified}
          currentUserEmail={email || ''}
          preselectedDocumentId={preselectedDocId}
        />
      )}

      {activePage === 'audit-trail' && (
        <AuditTrailPage auditLogs={auditLogs} loading={dataLoading} />
      )}

      {activePage === 'profile' && <ProfilePage />}

      <UploadDocumentModal
        open={uploadOpen}
        emailVerified={emailVerified}
        onClose={() => setUploadOpen(false)}
      />
    </AppShell>
  );
}

function TrustVaultRouter() {
  const { user, authReady } = useAuth();
  const [authView, setAuthView] = useState<AuthView>('login');

  if (!authReady) {
    return (
      <div className="min-h-screen bg-slate-50 flex items-center justify-center p-6">
        <div className="flex flex-col items-center gap-3 text-center">
          <div className="w-10 h-10 rounded-md bg-[#0B162C] flex items-center justify-center">
            <Shield className="w-5 h-5 text-white" aria-hidden="true" />
          </div>
          <p className="text-sm font-medium text-slate-700">
            Initializing TrustVault security session...
          </p>
        </div>
      </div>
    );
  }

  if (!user) {
    return authView === 'login' ? (
      <LoginPage onSwitchToRegister={() => setAuthView('register')} />
    ) : (
      <RegisterPage onSwitchToLogin={() => setAuthView('login')} />
    );
  }

  return <AuthenticatedWorkspace />;
}

export default function App() {
  return (
    <ErrorBoundary>
      <AuthProvider>
        <TrustVaultRouter />
      </AuthProvider>
    </ErrorBoundary>
  );
}
