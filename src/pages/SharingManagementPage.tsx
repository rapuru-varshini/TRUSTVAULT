import React, { useEffect, useMemo, useState } from 'react';
import { Ban, CheckCircle2, Search, Share2, ShieldOff } from 'lucide-react';
import { grantDocumentAccess, revokeDocumentAccess } from '../services/functionsClient';
import { DocumentRecord, PermissionLevel, SharePermission } from '../types/trustvault';
import { formatDateTime, validateEmail } from '../utils/formatters';
import { AlertBanner } from '../components/ui/AlertBanner';
import { EmptyState } from '../components/ui/EmptyState';
import { ModalDialog } from '../components/ui/ModalDialog';
import { TableSkeleton } from '../components/ui/TableSkeleton';

interface SharingManagementPageProps {
  ownedDocuments: DocumentRecord[];
  sharesByOwner: SharePermission[];
  loading: boolean;
  emailVerified: boolean;
  currentUserEmail: string;
  preselectedDocumentId: string | null;
}

export function SharingManagementPage({
  ownedDocuments,
  sharesByOwner,
  loading,
  emailVerified,
  currentUserEmail,
  preselectedDocumentId,
}: SharingManagementPageProps) {
  const [selectedDocumentId, setSelectedDocumentId] = useState(
    preselectedDocumentId || ownedDocuments[0]?.id || ''
  );
  const [recipientEmail, setRecipientEmail] = useState('');
  const [shareSearch, setShareSearch] = useState('');
  const [permission, setPermission] = useState<PermissionLevel>('VIEW');
  const [grantBusy, setGrantBusy] = useState(false);
  const [revokeTarget, setRevokeTarget] = useState<SharePermission | null>(null);
  const [revokeBusy, setRevokeBusy] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);
  const [feedback, setFeedback] = useState<{
    variant: 'info' | 'success' | 'warning' | 'error';
    title: string;
    message: string;
  } | null>(null);

  useEffect(() => {
    if (preselectedDocumentId && ownedDocuments.some((docItem) => docItem.id === preselectedDocumentId)) {
      setSelectedDocumentId(preselectedDocumentId);
      return;
    }

    if (ownedDocuments.length === 0) {
      if (selectedDocumentId !== '') {
        setSelectedDocumentId('');
      }
      return;
    }

    if (!ownedDocuments.some((docItem) => docItem.id === selectedDocumentId)) {
      setSelectedDocumentId(ownedDocuments[0].id);
    }
  }, [preselectedDocumentId, ownedDocuments, selectedDocumentId]);

  const filteredShares = useMemo(() => {
    const q = shareSearch.trim().toLowerCase();
    if (!q) return sharesByOwner;
    return sharesByOwner.filter(
      (s) =>
        s.documentName.toLowerCase().includes(q) ||
        s.recipientEmail.toLowerCase().includes(q) ||
        s.permission.toLowerCase().includes(q) ||
        s.status.toLowerCase().includes(q)
    );
  }, [sharesByOwner, shareSearch]);

  const handleGrantAccess = async (e: React.FormEvent) => {
    e.preventDefault();
    setFormError(null);
    setFeedback(null);

    if (!emailVerified) {
      setFeedback({
        variant: 'warning',
        title: 'Email Verification Required',
        message: 'Verify your email address before granting document permissions.',
      });
      return;
    }

    if (!selectedDocumentId) {
      setFormError('Select a document to share.');
      return;
    }

    const emailErr = validateEmail(recipientEmail);
    if (emailErr) {
      setFormError(emailErr);
      return;
    }

    if (recipientEmail.trim().toLowerCase() === currentUserEmail.trim().toLowerCase()) {
      setFormError('You already own this document. Enter a different recipient email.');
      return;
    }

    setGrantBusy(true);
    const result = await grantDocumentAccess({
      documentId: selectedDocumentId,
      recipientEmail: recipientEmail.trim().toLowerCase(),
      permission,
    });
    setGrantBusy(false);

    if (result.ok) {
      setRecipientEmail('');
      setFeedback({
        variant: 'success',
        title: 'Access granted',
        message: result.message,
      });
    } else if (result.pendingBackend) {
      setFeedback({
        variant: 'warning',
        title: `Pending Backend Operation: ${result.functionName}`,
        message: result.message,
      });
    } else {
      setFeedback({
        variant: 'error',
        title: 'Unable to grant access',
        message: result.message,
      });
    }
  };

  const handleConfirmRevoke = async () => {
    if (!revokeTarget) return;
    setRevokeBusy(true);
    const result = await revokeDocumentAccess({ shareId: revokeTarget.id });
    setRevokeBusy(false);
    setRevokeTarget(null);

    if (result.ok) {
      setFeedback({
        variant: 'success',
        title: 'Access revoked',
        message: result.message,
      });
    } else if (result.pendingBackend) {
      setFeedback({
        variant: 'warning',
        title: `Pending Backend Operation: ${result.functionName}`,
        message: result.message,
      });
    } else {
      setFeedback({
        variant: 'error',
        title: 'Revocation failed',
        message: result.message,
      });
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-xl font-semibold text-slate-900">Sharing Management</h2>
        <p className="mt-1 text-sm text-slate-600">
          Assign VIEW or DOWNLOAD permissions to verified recipients and revoke access at any time.
        </p>
      </div>

      {feedback && (
        <AlertBanner
          variant={feedback.variant}
          title={feedback.title}
          message={feedback.message}
          onDismiss={() => setFeedback(null)}
        />
      )}

      {/* Grant Access Form */}
      <section className="bg-white border border-slate-200 rounded-lg p-6">
        <h3 className="text-base font-semibold text-slate-900">Grant Document Permission</h3>
        <p className="mt-1 text-xs text-slate-600">
          Permissions are enforced server-side via Cloud Functions and logged in the audit trail.
        </p>

        <form onSubmit={handleGrantAccess} noValidate className="mt-5 grid grid-cols-1 md:grid-cols-12 gap-4 items-end">
          <div className="md:col-span-4">
            <label htmlFor="share-document-select" className="block text-sm font-medium text-slate-700">
              Document
            </label>
            <select
              id="share-document-select"
              value={selectedDocumentId}
              onChange={(e) => {
                setSelectedDocumentId(e.target.value);
                setFormError(null);
              }}
              disabled={ownedDocuments.length === 0}
              className="mt-1.5 block w-full px-3 py-2 text-sm bg-white border border-slate-300 rounded-md text-slate-900 disabled:bg-slate-100 disabled:text-slate-500 focus:outline-none focus:ring-2 focus:ring-blue-600/20 focus:border-blue-600"
            >
              {ownedDocuments.length === 0 ? (
                <option value="">No owned documents available</option>
              ) : (
                ownedDocuments.map((docItem) => (
                  <option key={docItem.id} value={docItem.id}>
                    {docItem.fileName}
                  </option>
                ))
              )}
            </select>
          </div>

          <div className="md:col-span-4">
            <label htmlFor="share-recipient-email" className="block text-sm font-medium text-slate-700">
              Recipient email
            </label>
            <input
              id="share-recipient-email"
              type="email"
              value={recipientEmail}
              onChange={(e) => {
                setRecipientEmail(e.target.value);
                setFormError(null);
              }}
              placeholder="recipient@organization.com"
              className="mt-1.5 block w-full px-3 py-2 text-sm bg-white border border-slate-300 rounded-md text-slate-900 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-600/20 focus:border-blue-600"
            />
          </div>

          <div className="md:col-span-2">
            <span className="block text-sm font-medium text-slate-700">Permission</span>
            <div className="mt-1.5 grid grid-cols-2 p-1 bg-slate-100 rounded-md border border-slate-200">
              <button
                type="button"
                onClick={() => setPermission('VIEW')}
                className={`py-1.5 text-xs font-semibold rounded transition-colors ${
                  permission === 'VIEW'
                    ? 'bg-white text-slate-900 shadow-xs'
                    : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                VIEW
              </button>
              <button
                type="button"
                onClick={() => setPermission('DOWNLOAD')}
                className={`py-1.5 text-xs font-semibold rounded transition-colors ${
                  permission === 'DOWNLOAD'
                    ? 'bg-white text-slate-900 shadow-xs'
                    : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                DOWNLOAD
              </button>
            </div>
          </div>

          <div className="md:col-span-2">
            <button
              type="submit"
              disabled={grantBusy}
              className="w-full inline-flex items-center justify-center gap-1.5 px-4 py-2 text-sm font-medium text-white bg-blue-600 hover:bg-blue-700 disabled:opacity-60 rounded-md transition-colors whitespace-nowrap"
            >
              <Share2 className="w-4 h-4" aria-hidden="true" />
              <span>{grantBusy ? 'Granting...' : 'Grant Access'}</span>
            </button>
          </div>
        </form>

        {formError && <p className="mt-2.5 text-xs text-red-600">{formError}</p>}
      </section>

      {/* Existing Permissions Table */}
      <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-200 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
          <div>
            <h3 className="text-base font-semibold text-slate-900">Existing Share Permissions</h3>
            <p className="text-xs text-slate-500 mt-0.5">
              Active and revoked grants issued for your owned documents
            </p>
          </div>
          <div className="flex items-center gap-3 flex-wrap">
            <div className="relative">
              <Search
                className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2"
                aria-hidden="true"
              />
              <input
                type="search"
                value={shareSearch}
                onChange={(e) => setShareSearch(e.target.value)}
                placeholder="Filter by document or recipient..."
                aria-label="Filter share permissions"
                className="pl-9 pr-3 py-1.5 text-xs bg-white border border-slate-300 rounded-md text-slate-900 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-600/20 focus:border-blue-600"
              />
            </div>
            <span className="text-xs text-slate-500 font-mono tabular-nums">
              {filteredShares.length} of {sharesByOwner.length} records
            </span>
          </div>
        </div>

        {loading ? (
          <TableSkeleton rows={4} columns={5} />
        ) : filteredShares.length === 0 ? (
          <EmptyState
            icon={<Share2 className="w-5 h-5" />}
            title={sharesByOwner.length === 0 ? 'No sharing permissions issued' : 'No matching share permissions'}
            description={
              sharesByOwner.length === 0
                ? 'Select one of your documents above and enter a recipient email to create a VIEW or DOWNLOAD grant.'
                : 'Adjust your filter query to inspect other share permissions.'
            }
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 bg-slate-50 text-xs font-medium text-slate-600">
                  <th className="px-6 py-3">Document</th>
                  <th className="px-6 py-3">Recipient</th>
                  <th className="px-6 py-3">Permission</th>
                  <th className="px-6 py-3">Status</th>
                  <th className="px-6 py-3">Granted</th>
                  <th className="px-6 py-3 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 text-sm">
                {filteredShares.map((share) => {
                  const isActive = share.status === 'ACTIVE';
                  return (
                    <tr key={share.id} className="hover:bg-slate-50 transition-colors">
                      <td className="px-6 py-3.5 font-medium text-slate-900 max-w-xs truncate">
                        {share.documentName}
                      </td>
                      <td className="px-6 py-3.5 text-slate-700">{share.recipientEmail}</td>
                      <td className="px-6 py-3.5 font-mono text-xs font-semibold text-slate-800 whitespace-nowrap">
                        {share.permission}
                      </td>
                      <td className="px-6 py-3.5 whitespace-nowrap">
                        <span
                          className={`inline-flex items-center gap-1.5 text-xs font-semibold ${
                            isActive ? 'text-emerald-700' : 'text-slate-500'
                          }`}
                        >
                          {isActive ? (
                            <CheckCircle2 className="w-3.5 h-3.5" aria-hidden="true" />
                          ) : (
                            <Ban className="w-3.5 h-3.5" aria-hidden="true" />
                          )}
                          <span>{share.status}</span>
                        </span>
                      </td>
                      <td className="px-6 py-3.5 text-slate-600 font-mono text-xs tabular-nums whitespace-nowrap">
                        {formatDateTime(share.createdAt)}
                      </td>
                      <td className="px-6 py-3.5 text-right whitespace-nowrap">
                        {isActive ? (
                          <button
                            type="button"
                            onClick={() => setRevokeTarget(share)}
                            className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium text-red-700 bg-red-50 hover:bg-red-100 rounded transition-colors"
                          >
                            <ShieldOff className="w-3.5 h-3.5" aria-hidden="true" />
                            <span>Revoke Access</span>
                          </button>
                        ) : (
                          <span className="text-xs text-slate-400">Revoked</span>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <ModalDialog
        open={Boolean(revokeTarget)}
        onClose={() => setRevokeTarget(null)}
        title="Revoke Document Access"
        description="Revocation immediately terminates the recipient's ability to view or download this document."
      >
        <div className="space-y-5">
          <p className="text-sm text-slate-700">
            Revoke <span className="font-semibold text-slate-900">{revokeTarget?.permission}</span> access to{' '}
            <span className="font-semibold text-slate-900">{revokeTarget?.documentName}</span> for{' '}
            <span className="font-semibold text-slate-900">{revokeTarget?.recipientEmail}</span>?
          </p>
          <div className="flex items-center justify-end gap-3 pt-2 border-t border-slate-200">
            <button
              type="button"
              onClick={() => setRevokeTarget(null)}
              className="px-4 py-2 text-sm font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded-md"
            >
              Cancel
            </button>
            <button
              type="button"
              onClick={() => void handleConfirmRevoke()}
              disabled={revokeBusy}
              className="px-4 py-2 text-sm font-medium text-white bg-red-600 hover:bg-red-700 disabled:opacity-60 rounded-md"
            >
              {revokeBusy ? 'Revoking...' : 'Confirm Revocation'}
            </button>
          </div>
        </div>
      </ModalDialog>
    </div>
  );
}
