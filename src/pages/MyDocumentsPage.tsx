import { useEffect, useMemo, useState } from 'react';
import { Download, Eye, FileText, Info, Search, Share2, Trash2, Upload } from 'lucide-react';
import { deleteDocumentSecure, fetchAuthorizedDocumentStream } from '../services/functionsClient';
import { DocumentRecord, PermissionLevel } from '../types/trustvault';
import { formatBytes, formatDateTime, getFileTypeLabel } from '../utils/formatters';
import { AlertBanner } from '../components/ui/AlertBanner';
import { EmptyState } from '../components/ui/EmptyState';
import { ModalDialog } from '../components/ui/ModalDialog';
import { TableSkeleton } from '../components/ui/TableSkeleton';

interface MyDocumentsPageProps {
  documents: DocumentRecord[];
  loading: boolean;
  emailVerified: boolean;
  onOpenUpload: () => void;
  onShareDocument: (documentId: string) => void;
}

interface PreviewState {
  fileName: string;
  contentType: string;
  objectUrl: string;
  textPreview: string | null;
}

export function MyDocumentsPage({
  documents,
  loading,
  emailVerified,
  onOpenUpload,
  onShareDocument,
}: MyDocumentsPageProps) {
  const [searchQuery, setSearchQuery] = useState('');
  const [activeDocId, setActiveDocId] = useState<string | null>(null);
  const [preview, setPreview] = useState<PreviewState | null>(null);
  const [detailsTarget, setDetailsTarget] = useState<DocumentRecord | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<DocumentRecord | null>(null);
  const [deleteBusy, setDeleteBusy] = useState(false);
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

  const filteredDocuments = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    if (!q) return documents;
    return documents.filter(
      (d) =>
        d.fileName.toLowerCase().includes(q) ||
        getFileTypeLabel(d.mimeType, d.fileName).toLowerCase().includes(q)
    );
  }, [documents, searchQuery]);

  const handleOwnerAccess = async (docItem: DocumentRecord, mode: PermissionLevel) => {
    if (!emailVerified) {
      setFeedback({
        variant: 'warning',
        title: 'Email Verification Required',
        message: 'Verify your email address before viewing or downloading confidential documents.',
      });
      return;
    }

    setActiveDocId(docItem.id);
    setFeedback(null);

    const result = await fetchAuthorizedDocumentStream({
      documentId: docItem.id,
      mode,
    });

    setActiveDocId(null);

    if (result.ok && result.data) {
      const { blob, contentType, fileName } = result.data;
      if (mode === 'DOWNLOAD') {
        const downloadUrl = URL.createObjectURL(blob);
        const anchor = document.createElement('a');
        anchor.href = downloadUrl;
        anchor.download = fileName || docItem.fileName;
        document.body.appendChild(anchor);
        anchor.click();
        anchor.remove();
        URL.revokeObjectURL(downloadUrl);
        setFeedback({
          variant: 'success',
          title: 'Download Authorized',
          message: `"${docItem.fileName}" was streamed securely and logged in the audit trail.`,
        });
      } else {
        const isText =
          contentType.startsWith('text/') || contentType === 'application/json';
        const textPreview = isText ? await blob.text() : null;
        const objectUrl = URL.createObjectURL(blob);
        setPreview({
          fileName: docItem.fileName,
          contentType,
          objectUrl,
          textPreview,
        });
      }
    } else if (result.pendingBackend) {
      setFeedback({
        variant: 'warning',
        title: `Backend Unavailable: ${result.functionName}`,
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

  const handleConfirmDelete = async () => {
    if (!deleteTarget) return;
    if (!emailVerified) {
      setFeedback({
        variant: 'warning',
        title: 'Email Verification Required',
        message: 'Verify your email address before deleting confidential documents.',
      });
      setDeleteTarget(null);
      return;
    }

    setDeleteBusy(true);
    const result = await deleteDocumentSecure({ documentId: deleteTarget.id });
    setDeleteBusy(false);
    setDeleteTarget(null);

    if (result.ok) {
      setFeedback({
        variant: 'success',
        title: 'Document deleted',
        message: result.message,
      });
    } else if (result.pendingBackend) {
      setFeedback({
        variant: 'warning',
        title: `Backend Unavailable: ${result.functionName}`,
        message: result.message,
      });
    } else {
      setFeedback({
        variant: 'error',
        title: 'Delete failed',
        message: result.message,
      });
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h2 className="text-xl font-semibold text-slate-900">My Documents</h2>
          <p className="mt-1 text-sm text-slate-600">
            Confidential documents owned by your account. Preview, download, share, or permanently remove files.
          </p>
        </div>
        <button
          type="button"
          onClick={onOpenUpload}
          className="inline-flex items-center gap-2 px-4 py-2 text-sm font-medium text-white bg-blue-600 hover:bg-blue-700 rounded-md transition-colors whitespace-nowrap shrink-0 self-start sm:self-auto"
        >
          <Upload className="w-4 h-4" aria-hidden="true" />
          <span>Upload Document</span>
        </button>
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
              placeholder="Search owned documents..."
              aria-label="Search owned documents"
              className="w-full pl-9 pr-3.5 py-2 text-sm bg-white border border-slate-300 rounded-md text-slate-900 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-600/20 focus:border-blue-600"
            />
          </div>
          <p className="text-xs text-slate-500 font-mono tabular-nums">
            {filteredDocuments.length} of {documents.length} documents
          </p>
        </div>

        {loading ? (
          <TableSkeleton rows={5} columns={5} />
        ) : filteredDocuments.length === 0 ? (
          <EmptyState
            icon={<FileText className="w-5 h-5" />}
            title={documents.length === 0 ? 'No documents in your vault' : 'No matching documents'}
            description={
              documents.length === 0
                ? 'Confidential documents uploaded through the secure backend will appear here with preview, download, sharing, and deletion controls.'
                : 'Adjust your search query to view owned documents.'
            }
            actionLabel={documents.length === 0 ? 'Upload Document' : undefined}
            onAction={documents.length === 0 ? onOpenUpload : undefined}
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 bg-slate-50 text-xs font-medium text-slate-600">
                  <th className="px-6 py-3">File Name</th>
                  <th className="px-6 py-3">Type</th>
                  <th className="px-6 py-3">Upload Date</th>
                  <th className="px-6 py-3 text-right">File Size</th>
                  <th className="px-6 py-3 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 text-sm">
                {filteredDocuments.map((docItem) => {
                  const isBusy = activeDocId === docItem.id;
                  return (
                    <tr key={docItem.id} className="hover:bg-slate-50 transition-colors">
                      <td className="px-6 py-3.5 font-medium text-slate-900 max-w-xs truncate">
                        {docItem.fileName}
                      </td>
                      <td className="px-6 py-3.5 text-slate-600 whitespace-nowrap">
                        {getFileTypeLabel(docItem.mimeType, docItem.fileName)}
                      </td>
                      <td className="px-6 py-3.5 text-slate-600 font-mono text-xs tabular-nums whitespace-nowrap">
                        {formatDateTime(docItem.createdAt)}
                      </td>
                      <td className="px-6 py-3.5 text-slate-700 font-mono text-xs tabular-nums text-right whitespace-nowrap">
                        {formatBytes(docItem.sizeBytes)}
                      </td>
                      <td className="px-6 py-3.5 text-right whitespace-nowrap">
                        <div className="inline-flex items-center gap-2">
                          <button
                            type="button"
                            onClick={() => setDetailsTarget(docItem)}
                            className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded transition-colors"
                          >
                            <Info className="w-3.5 h-3.5" aria-hidden="true" />
                            <span>Details</span>
                          </button>
                          <button
                            type="button"
                            disabled={isBusy}
                            onClick={() => void handleOwnerAccess(docItem, 'VIEW')}
                            className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 disabled:opacity-50 rounded transition-colors"
                          >
                            <Eye className="w-3.5 h-3.5" aria-hidden="true" />
                            <span>View</span>
                          </button>
                          <button
                            type="button"
                            disabled={isBusy}
                            onClick={() => void handleOwnerAccess(docItem, 'DOWNLOAD')}
                            className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium text-slate-700 bg-slate-100 hover:bg-slate-200 disabled:opacity-50 rounded transition-colors"
                          >
                            <Download className="w-3.5 h-3.5" aria-hidden="true" />
                            <span>Download</span>
                          </button>
                          <button
                            type="button"
                            onClick={() => onShareDocument(docItem.id)}
                            className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium text-blue-700 bg-blue-50 hover:bg-blue-100 rounded transition-colors"
                          >
                            <Share2 className="w-3.5 h-3.5" aria-hidden="true" />
                            <span>Share</span>
                          </button>
                          <button
                            type="button"
                            onClick={() => setDeleteTarget(docItem)}
                            className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium text-red-700 bg-red-50 hover:bg-red-100 rounded transition-colors"
                          >
                            <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />
                            <span>Delete</span>
                          </button>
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
        open={Boolean(preview)}
        onClose={closePreview}
        title={preview?.fileName || 'Secure Document Viewer'}
        description="Streamed via authenticated backend proxy. Ephemeral memory handle clears when closed."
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

      <ModalDialog
        open={Boolean(detailsTarget)}
        onClose={() => setDetailsTarget(null)}
        title="Document Details"
        description="Authoritative metadata stored in Cloud Firestore; binary object isolated in private Cloudflare R2."
      >
        {detailsTarget && (
          <dl className="space-y-3 text-sm">
            <div className="grid grid-cols-3 gap-2 py-2 border-b border-slate-100">
              <dt className="text-slate-500">Document ID</dt>
              <dd className="col-span-2 font-mono text-xs text-slate-900 break-all">
                {detailsTarget.id}
              </dd>
            </div>
            <div className="grid grid-cols-3 gap-2 py-2 border-b border-slate-100">
              <dt className="text-slate-500">File Name</dt>
              <dd className="col-span-2 font-medium text-slate-900 break-all">
                {detailsTarget.fileName}
              </dd>
            </div>
            <div className="grid grid-cols-3 gap-2 py-2 border-b border-slate-100">
              <dt className="text-slate-500">MIME Type</dt>
              <dd className="col-span-2 font-mono text-xs text-slate-900">
                {detailsTarget.mimeType}
              </dd>
            </div>
            <div className="grid grid-cols-3 gap-2 py-2 border-b border-slate-100">
              <dt className="text-slate-500">Size</dt>
              <dd className="col-span-2 font-mono text-xs tabular-nums text-slate-900">
                {formatBytes(detailsTarget.sizeBytes)} ({detailsTarget.sizeBytes.toLocaleString()} bytes)
              </dd>
            </div>
            <div className="grid grid-cols-3 gap-2 py-2 border-b border-slate-100">
              <dt className="text-slate-500">Status</dt>
              <dd className="col-span-2 font-mono text-xs font-semibold text-emerald-700">
                {detailsTarget.status}
              </dd>
            </div>
            <div className="grid grid-cols-3 gap-2 py-2 border-b border-slate-100">
              <dt className="text-slate-500">Active Shares</dt>
              <dd className="col-span-2 font-mono text-xs tabular-nums text-slate-900">
                {detailsTarget.shareCount}
              </dd>
            </div>
            <div className="grid grid-cols-3 gap-2 py-2 border-b border-slate-100">
              <dt className="text-slate-500">Uploaded</dt>
              <dd className="col-span-2 font-mono text-xs tabular-nums text-slate-900">
                {formatDateTime(detailsTarget.createdAt)}
              </dd>
            </div>
            <div className="grid grid-cols-3 gap-2 py-2">
              <dt className="text-slate-500">Last Updated</dt>
              <dd className="col-span-2 font-mono text-xs tabular-nums text-slate-900">
                {formatDateTime(detailsTarget.updatedAt)}
              </dd>
            </div>
          </dl>
        )}
      </ModalDialog>

      <ModalDialog
        open={Boolean(deleteTarget)}
        onClose={() => setDeleteTarget(null)}
        title="Confirm Permanent Deletion"
        description="Deleting a document revokes all active recipient permissions and removes the private file from Cloudflare R2 storage."
      >
        <div className="space-y-5">
          <p className="text-sm text-slate-700">
            Are you sure you want to delete{' '}
            <span className="font-semibold text-slate-900">{deleteTarget?.fileName}</span>? This action is recorded in the audit trail and cannot be undone.
          </p>
          <div className="flex items-center justify-end gap-3 pt-2 border-t border-slate-200">
            <button
              type="button"
              onClick={() => setDeleteTarget(null)}
              className="px-4 py-2 text-sm font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded-md"
            >
              Cancel
            </button>
            <button
              type="button"
              onClick={() => void handleConfirmDelete()}
              disabled={deleteBusy}
              className="px-4 py-2 text-sm font-medium text-white bg-red-600 hover:bg-red-700 disabled:opacity-60 rounded-md"
            >
              {deleteBusy ? 'Deleting...' : 'Delete Document'}
            </button>
          </div>
        </div>
      </ModalDialog>
    </div>
  );
}
