import { CheckCircle2, FileText, History, Share2, ShieldAlert, Users } from 'lucide-react';
import {
  AuditLogEntry,
  DocumentRecord,
  NavPage,
  SharePermission,
} from '../types/trustvault';
import { BACKEND_ENDPOINTS } from '../services/functionsClient';
import { formatBytes, formatDateTime, getFileTypeLabel } from '../utils/formatters';
import { EmptyState } from '../components/ui/EmptyState';
import { StatBlock } from '../components/ui/StatBlock';
import { TableSkeleton } from '../components/ui/TableSkeleton';

interface DashboardPageProps {
  ownedDocuments: DocumentRecord[];
  sharedWithMe: SharePermission[];
  sharesByOwner: SharePermission[];
  auditLogs: AuditLogEntry[];
  loading: boolean;
  emailVerified: boolean;
  onNavigate: (page: NavPage) => void;
  onOpenUpload: () => void;
}

export function DashboardPage({
  ownedDocuments,
  sharedWithMe,
  sharesByOwner,
  auditLogs,
  loading,
  emailVerified,
  onNavigate,
  onOpenUpload,
}: DashboardPageProps) {
  const activeSharesByMe = sharesByOwner.filter((s) => s.status === 'ACTIVE');
  const recentDocuments = ownedDocuments.slice(0, 5);
  const recentEvents = auditLogs.slice(0, 6);

  return (
    <div className="space-y-8">
      <div>
        <h2 className="text-xl font-semibold text-slate-900">Security Overview</h2>
        <p className="mt-1 text-sm text-slate-600">
          Live summary of documents, active sharing permissions, and tamper-evident audit activity.
        </p>
      </div>

      {/* KPI Summary Grid */}
      <div className="grid grid-cols-1 sm:grid-cols-3 gap-5">
        <StatBlock
          label="Total Documents Owned"
          value={ownedDocuments.length}
          caption="Confidential files stored in your vault"
          loading={loading}
        />
        <StatBlock
          label="Shared With Me"
          value={sharedWithMe.length}
          caption="Active external grants assigned to you"
          loading={loading}
        />
        <StatBlock
          label="Shared By Me"
          value={activeSharesByMe.length}
          caption="Active recipient permissions you issued"
          loading={loading}
        />
      </div>

      {/* Two-Column Activity Sections */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 items-start">
        {/* Recent Document Activity */}
        <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
          <div className="px-6 py-4 border-b border-slate-200 flex items-center justify-between gap-4">
            <div className="min-w-0">
              <h3 className="text-base font-semibold text-slate-900">Recent Document Activity</h3>
              <p className="text-xs text-slate-500 mt-0.5">Latest files registered under your ownership</p>
            </div>
            <button
              type="button"
              onClick={() => onNavigate('my-documents')}
              className="text-xs font-semibold text-blue-600 hover:text-blue-700 whitespace-nowrap shrink-0"
            >
              View all
            </button>
          </div>

          {loading ? (
            <TableSkeleton rows={4} columns={3} />
          ) : recentDocuments.length === 0 ? (
            <EmptyState
              icon={<FileText className="w-5 h-5" />}
              title="No documents uploaded yet"
              description={
                emailVerified
                  ? 'Your owned documents from Firestore will appear here once uploaded through Cloud Functions.'
                  : 'Verify your email address to enable Firestore document queries.'
              }
              actionLabel="Upload Document"
              onAction={onOpenUpload}
            />
          ) : (
            <ul className="divide-y divide-slate-200">
              {recentDocuments.map((docItem) => (
                <li
                  key={docItem.id}
                  className="px-6 py-3.5 flex items-center justify-between gap-4 hover:bg-slate-50 transition-colors"
                >
                  <div className="min-w-0">
                    <p className="text-sm font-medium text-slate-900 truncate">{docItem.fileName}</p>
                    <p className="mt-0.5 text-xs text-slate-500 flex items-center gap-1.5 flex-wrap">
                      <span>{getFileTypeLabel(docItem.mimeType, docItem.fileName)}</span>
                      <span aria-hidden="true">·</span>
                      <span className="font-mono tabular-nums">{formatBytes(docItem.sizeBytes)}</span>
                      <span aria-hidden="true">·</span>
                      <span className="font-mono tabular-nums">{docItem.shareCount} active shares</span>
                    </p>
                  </div>
                  <span className="text-xs text-slate-500 font-mono tabular-nums whitespace-nowrap shrink-0">
                    {formatDateTime(docItem.updatedAt || docItem.createdAt)}
                  </span>
                </li>
              ))}
            </ul>
          )}
        </section>

        {/* Recent Security Events */}
        <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
          <div className="px-6 py-4 border-b border-slate-200 flex items-center justify-between gap-4">
            <div className="min-w-0">
              <h3 className="text-base font-semibold text-slate-900">Recent Security Events</h3>
              <p className="text-xs text-slate-500 mt-0.5">Read-only entries recorded by Cloud Functions</p>
            </div>
            <button
              type="button"
              onClick={() => onNavigate('audit-trail')}
              className="text-xs font-semibold text-blue-600 hover:text-blue-700 whitespace-nowrap shrink-0"
            >
              Inspect trail
            </button>
          </div>

          {loading ? (
            <TableSkeleton rows={4} columns={3} />
          ) : recentEvents.length === 0 ? (
            <EmptyState
              icon={<History className="w-5 h-5" />}
              title="No security events recorded"
              description="Tamper-evident audit entries are written exclusively by server-side Cloud Functions during upload, share, view, download, revoke, and delete operations."
              actionLabel="Open Audit Trail"
              onAction={() => onNavigate('audit-trail')}
            />
          ) : (
            <ul className="divide-y divide-slate-200">
              {recentEvents.map((evt) => {
                const isSuccess = evt.result === 'SUCCESS';
                return (
                  <li
                    key={evt.id}
                    className="px-6 py-3.5 flex items-start justify-between gap-4 hover:bg-slate-50 transition-colors"
                  >
                    <div className="min-w-0">
                      <div className="flex items-center gap-2 text-sm">
                        {isSuccess ? (
                          <CheckCircle2 className="w-4 h-4 text-emerald-600 shrink-0" aria-hidden="true" />
                        ) : (
                          <ShieldAlert className="w-4 h-4 text-red-600 shrink-0" aria-hidden="true" />
                        )}
                        <span className="font-medium text-slate-900 truncate">
                          {evt.action.replace('_', ' ')} — {evt.documentName || evt.documentId}
                        </span>
                      </div>
                      <p className="mt-0.5 text-xs text-slate-500 truncate pl-6">
                        {evt.actorEmail} · {evt.result}
                      </p>
                    </div>
                    <span className="text-xs text-slate-500 font-mono tabular-nums whitespace-nowrap shrink-0">
                      {formatDateTime(evt.timestamp)}
                    </span>
                  </li>
                );
              })}
            </ul>
          )}
        </section>
      </div>

      {/* Backend Security Architecture Matrix */}
      <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-200 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2">
          <div>
            <h3 className="text-base font-semibold text-slate-900">
              Privileged Backend Endpoints
            </h3>
            <p className="text-xs text-slate-600 mt-0.5">
              Client security rules block direct writes to documents, shares, storage, and audit logs. Protected operations execute server-side when the Express backend, local emulator suite, or Cloud Functions runtime is active.
            </p>
          </div>
          <div className="flex items-center gap-3 shrink-0">
            <button
              type="button"
              onClick={() => onNavigate('sharing')}
              className="inline-flex items-center gap-1.5 text-xs font-semibold text-blue-600 hover:text-blue-700 whitespace-nowrap"
            >
              <Share2 className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Sharing Console</span>
            </button>
            <span className="text-slate-300" aria-hidden="true">·</span>
            <button
              type="button"
              onClick={() => onNavigate('shared-with-me')}
              className="inline-flex items-center gap-1.5 text-xs font-semibold text-blue-600 hover:text-blue-700 whitespace-nowrap"
            >
              <Users className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Shared With Me</span>
            </button>
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-200 bg-slate-50 text-xs font-medium text-slate-600">
                <th className="px-6 py-3">Endpoint</th>
                <th className="px-6 py-3">Responsibility</th>
                <th className="px-6 py-3">Runtime Requirement</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 text-sm">
              {BACKEND_ENDPOINTS.map((op) => (
                <tr key={op.functionName} className="hover:bg-slate-50">
                  <td className="px-6 py-3 font-mono text-xs font-medium text-slate-900 whitespace-nowrap">
                    {op.method} /{op.functionName}
                  </td>
                  <td className="px-6 py-3 text-slate-600 text-xs sm:text-sm">
                    {op.purpose}
                  </td>
                  <td className="px-6 py-3 text-xs font-medium text-slate-700 whitespace-nowrap">
                    {op.stage}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
