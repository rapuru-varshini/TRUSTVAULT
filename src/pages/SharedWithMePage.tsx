import { useEffect, useMemo, useState } from 'react';
import { Download, Eye, Info, Search, Users } from 'lucide-react';
import { fetchAuthorizedDocumentStream } from '../services/functionsClient';
import { PermissionLevel, SharePermission } from '../types/trustvault';
import { formatBytes, formatDateTime, getFileTypeLabel } from '../utils/formatters';
import { AlertBanner } from '../components/ui/AlertBanner';
import { EmptyState } from '../components/ui/EmptyState';
import { ModalDialog } from '../components/ui/ModalDialog';
import { TableSkeleton } from '../components/ui/TableSkeleton';

interface SharedWithMePageProps {
  shares: SharePermission[];
  loading: boolean;
  emailVerified: boolean;
}

interface PreviewState {
  fileName: string;
  contentType: string;
  objectUrl: string;
  textPreview: string | null;
}

export function SharedWithMePage({
  shares,
  loading,
  emailVerified,
}: SharedWithMePageProps) {
  const [searchQuery, setSearchQuery] = useState('');
  const [activeShareId, setActiveShareId] = useState<string | null>(null);
  const [detailsTarget, setDetailsTarget] = useState<SharePermission | null>(null);
  const [preview, setPreview] = useState<PreviewState | null>(null);
  const [feedback, setFeedback] = useState<{
    variant: 'info' | 'success' | 'warning' | 'error';
    title: string;
    message: string;
  } | null>(null);

  useEffect(() => {
    return () => {
      if (preview?.objectUrl) {
        URL.revokeObjectURL(preview.objectUrl);
      }
    };
  }, [preview]);

  const closePreview = () => {
    if (preview?.objectUrl) {
      URL.revokeObjectURL(preview.objectUrl);
    }
    setPreview(null);
  };

  const filteredShares = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    if (!q) return shares;
    return shares.filter(
      (s) =>
        s.documentName.toLowerCase().includes(q) ||
        s.ownerName.toLowerCase().includes(q) ||
        s.ownerEmail.toLowerCase().includes(q)
    );
  }, [shares, searchQuery]);

  const handleAccess = async (share: SharePermission, mode: PermissionLevel) => {
    if (!emailVerified) {
      setFeedback({
        variant: 'warning',
        title: 'Email Verification Required',
        message: 'Verify your email address before accessing shared confidential documents.',
      });
      return;
    }

    setActiveShareId(share.id);
    setFeedback(null);

    const result = await fetchAuthorizedDocumentStream({
      documentId: share.documentId,
      mode,
    });

    setActiveShareId(null);

    if (result.ok && result.data) {
      const { blob, contentType, fileName } = result.data;
      if (mode === 'DOWNLOAD') {
        const downloadUrl = URL.createObjectURL(blob);
        const anchor = document.createElement('a');
        anchor.href = downloadUrl;
        anchor.download = fileName || share.documentName;
        document.body.appendChild(anchor);
        anchor.click();
        anchor.remove();
        URL.revokeObjectURL(downloadUrl);
        setFeedback({
          variant: 'success',
          title: 'Download Authorized',
          message: `"${share.documentName}" was streamed securely and logged in the audit trail.`,
        });
      } else {
        const isText =
          contentType.startsWith('text/') || contentType === 'application/json';
        const textPreview = isText ? await blob.text() : null;
        const objectUrl = URL.createObjectURL(blob);
        setPreview({
          fileName: share.documentName,
          contentType,
          objectUrl,
          textPreview,
        });
      }
    } else if (result.pendingBackend) {
      setFeedback({
        variant: 'warning',
        title: `Endpoint Not Deployed: ${result.functionName}`,
        message: result.message,
      });
    } else {
      setFeedback({
        variant: 'error',
        title: 'Access Denied or Unavailable',
        message: result.message,
      });
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-xl font-semibold text-slate-900">Shared With Me</h2>
        <p className="mt-1 text-sm text-slate-600">
          Confidential documents explicitly shared with your verified email. Actions reflect your server-assigned VIEW or DOWNLOAD permission.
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

      <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-200 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
          <div className="relative flex-1 max-w-sm">
            <Search
              className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2"
              aria-hidden="true"
            />
            <input
              type="search"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Search by document or owner..."
              aria-label="Search shared documents"
              className="w-full pl-9 pr-3.5 py-2 text-sm bg-white border border-slate-300 rounded-md text-slate-900 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-600/20 focus:border-blue-600"
            />
          </div>
          <p className="text-xs text-slate-500 font-mono tabular-nums">
            {filteredShares.length} shared documents
          </p>
        </div>

        {loading ? (
          <TableSkeleton rows={4} columns={5} />
        ) : filteredShares.length === 0 ? (
          <EmptyState
            icon={<Users className="w-5 h-5" />}
            title={shares.length === 0 ? 'No documents shared with you' : 'No matching shared documents'}
            description={
              shares.length === 0
                ? 'When another TrustVault user grants you VIEW or DOWNLOAD access to a document, it will appear here.'
                : 'Try adjusting your search query.'
            }
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 bg-slate-50 text-xs font-medium text-slate-600">
                  <th className="px-6 py-3">Document</th>
                  <th className="px-6 py-3">Owner</th>
                  <th className="px-6 py-3">Permission</th>
                  <th className="px-6 py-3">Shared Date</th>
                  <th className="px-6 py-3 text-right">Access</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 text-sm">
                {filteredShares.map((share) => {
                  const isBusy = activeShareId === share.id;
                  const canDownload = share.permission === 'DOWNLOAD';
                  return (
                    <tr key={share.id} className="hover:bg-slate-50 transition-colors">
                      <td className="px-6 py-3.5">
                        <p className="font-medium text-slate-900 truncate max-w-xs">
                          {share.documentName}
                        </p>
                        <p className="text-xs text-slate-500 mt-0.5">
                          {getFileTypeLabel(share.mimeType, share.documentName)} ·{' '}
                          <span className="font-mono tabular-nums">
                            {formatBytes(share.sizeBytes)}
                          </span>
                        </p>
                      </td>
                      <td className="px-6 py-3.5">
                        <p className="text-slate-900 font-medium">{share.ownerName}</p>
                        <p className="text-xs text-slate-500">{share.ownerEmail}</p>
                      </td>
                      <td className="px-6 py-3.5 whitespace-nowrap">
                        <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-slate-800">
                          {canDownload ? (
                            <Download className="w-3.5 h-3.5 text-blue-600" aria-hidden="true" />
                          ) : (
                            <Eye className="w-3.5 h-3.5 text-slate-600" aria-hidden="true" />
                          )}
                          <span>{canDownload ? 'DOWNLOAD' : 'VIEW ONLY'}</span>
                        </span>
                      </td>
                      <td className="px-6 py-3.5 text-slate-600 font-mono text-xs tabular-nums whitespace-nowrap">
                        {formatDateTime(share.createdAt)}
                      </td>
                      <td className="px-6 py-3.5 text-right whitespace-nowrap">
                        <div className="inline-flex items-center gap-2">
                          <button
                            type="button"
                            onClick={() => setDetailsTarget(share)}
                            className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded transition-colors"
                          >
                            <Info className="w-3.5 h-3.5" aria-hidden="true" />
                            <span>Details</span>
                          </button>
                          <button
                            type="button"
                            disabled={isBusy}
                            onClick={() => void handleAccess(share, 'VIEW')}
                            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 disabled:opacity-50 rounded transition-colors"
                          >
                            <Eye className="w-3.5 h-3.5" aria-hidden="true" />
                            <span>View</span>
                          </button>
                          {canDownload && (
                            <button
                              type="button"
                              disabled={isBusy}
                              onClick={() => void handleAccess(share, 'DOWNLOAD')}
                              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-white bg-blue-600 hover:bg-blue-700 disabled:opacity-50 rounded transition-colors"
                            >
                              <Download className="w-3.5 h-3.5" aria-hidden="true" />
                              <span>Download</span>
                            </button>
                          )}
                        </div>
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
        open={Boolean(detailsTarget)}
        onClose={() => setDetailsTarget(null)}
        title="Shared Document Details"
        description="Permission metadata verified by the TrustVault server on every access request."
      >
        {detailsTarget && (
          <dl className="space-y-3 text-sm">
            <div className="grid grid-cols-3 gap-2 py-2 border-b border-slate-100">
              <dt className="text-slate-500">Document ID</dt>
              <dd className="col-span-2 font-mono text-xs text-slate-900 break-all">
                {detailsTarget.documentId}
              </dd>
            </div>
            <div className="grid grid-cols-3 gap-2 py-2 border-b border-slate-100">
              <dt className="text-slate-500">Document Name</dt>
              <dd className="col-span-2 font-medium text-slate-900 break-all">
                {detailsTarget.documentName}
              </dd>
            </div>
            <div className="grid grid-cols-3 gap-2 py-2 border-b border-slate-100">
              <dt className="text-slate-500">Owner</dt>
              <dd className="col-span-2 text-slate-900">
                {detailsTarget.ownerName}{' '}
                <span className="block text-xs text-slate-500">{detailsTarget.ownerEmail}</span>
              </dd>
            </div>
            <div className="grid grid-cols-3 gap-2 py-2 border-b border-slate-100">
              <dt className="text-slate-500">MIME Type & Size</dt>
              <dd className="col-span-2 font-mono text-xs text-slate-900">
                {detailsTarget.mimeType} · {formatBytes(detailsTarget.sizeBytes)}
              </dd>
            </div>
            <div className="grid grid-cols-3 gap-2 py-2 border-b border-slate-100">
              <dt className="text-slate-500">Permission</dt>
              <dd className="col-span-2 font-mono text-xs font-semibold text-blue-700">
                {detailsTarget.permission}
              </dd>
            </div>
            <div className="grid grid-cols-3 gap-2 py-2">
              <dt className="text-slate-500">Granted On</dt>
              <dd className="col-span-2 font-mono text-xs tabular-nums text-slate-900">
                {formatDateTime(detailsTarget.createdAt)}
              </dd>
            </div>
          </dl>
        )}
      </ModalDialog>

      <ModalDialog
        open={Boolean(preview)}
        onClose={closePreview}
        title={preview?.fileName || 'Secure Document Viewer'}
        description="Streamed via authenticated Cloud Function proxy. Ephemeral memory handle clears when closed."
      >
        {preview && (
          <div className="space-y-4">
            {preview.textPreview !== null ? (
              <pre className="p-4 bg-slate-50 border border-slate-200 rounded-md text-xs font-mono text-slate-800 max-h-96 overflow-auto whitespace-pre-wrap">
                {preview.textPreview}
              </pre>
            ) : preview.contentType.startsWith('image/') ? (
              <img
                src={preview.objectUrl}
                alt={preview.fileName}
                referrerPolicy="no-referrer"
                className="max-h-96 w-full object-contain rounded border border-slate-200 bg-slate-50"
              />
            ) : preview.contentType === 'application/pdf' ? (
              <iframe
                src={preview.objectUrl}
                title={preview.fileName}
                className="w-full h-96 border border-slate-200 rounded"
              />
            ) : (
              <p className="text-sm text-slate-700">
                Inline preview is not available for MIME type{' '}
                <span className="font-mono text-xs">{preview.contentType}</span>.
              </p>
            )}
            <div className="flex justify-end pt-2 border-t border-slate-200">
              <button
                type="button"
                onClick={closePreview}
                className="px-4 py-2 text-sm font-medium text-white bg-slate-900 hover:bg-slate-800 rounded-md"
              >
                Close Viewer
              </button>
            </div>
          </div>
        )}
      </ModalDialog>
    </div>
  );
}
