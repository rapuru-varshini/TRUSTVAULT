import { useMemo, useState } from 'react';
import { AlertCircle, CheckCircle2, Eye, History, Search, ShieldAlert, ShieldCheck } from 'lucide-react';
import { verifyAuditChainIntegrity } from '../services/functionsClient';
import { AuditAction, AuditLogEntry, AuditResult } from '../types/trustvault';
import { formatDateTime } from '../utils/formatters';
import { AlertBanner } from '../components/ui/AlertBanner';
import { EmptyState } from '../components/ui/EmptyState';
import { ModalDialog } from '../components/ui/ModalDialog';
import { TableSkeleton } from '../components/ui/TableSkeleton';

interface AuditTrailPageProps {
  auditLogs: AuditLogEntry[];
  loading: boolean;
}

const ACTION_OPTIONS: { value: 'ALL' | AuditAction; label: string }[] = [
  { value: 'ALL', label: 'All Actions' },
  { value: 'LOGIN', label: 'Login' },
  { value: 'UPLOAD', label: 'Upload' },
  { value: 'SHARE_GRANTED', label: 'Share Granted' },
  { value: 'SHARE_REVOKED', label: 'Share Revoked' },
  { value: 'ACCESS_STARTED', label: 'Access Started' },
  { value: 'ACCESS_FAILED', label: 'Access Failed' },
  { value: 'VIEW', label: 'View' },
  { value: 'DOWNLOAD', label: 'Download' },
  { value: 'DELETE', label: 'Delete' },
  { value: 'ACCESS_DENIED', label: 'Access Denied' },
];

const RESULT_OPTIONS: { value: 'ALL' | AuditResult; label: string }[] = [
  { value: 'ALL', label: 'All Results' },
  { value: 'SUCCESS', label: 'Success' },
  { value: 'DENIED', label: 'Denied' },
  { value: 'ERROR', label: 'Error' },
];

export function AuditTrailPage({ auditLogs, loading }: AuditTrailPageProps) {
  const [searchQuery, setSearchQuery] = useState('');
  const [actionFilter, setActionFilter] = useState<'ALL' | AuditAction>('ALL');
  const [resultFilter, setResultFilter] = useState<'ALL' | AuditResult>('ALL');
  const [selectedEvent, setSelectedEvent] = useState<AuditLogEntry | null>(null);
  const [verifyBusy, setVerifyBusy] = useState(false);
  const [verifyFeedback, setVerifyFeedback] = useState<{
    variant: 'info' | 'success' | 'warning' | 'error';
    title: string;
    message: string;
  } | null>(null);

  const handleVerifyIntegrity = async () => {
    setVerifyBusy(true);
    setVerifyFeedback(null);
    const result = await verifyAuditChainIntegrity();
    setVerifyBusy(false);

    if (result.ok && result.data) {
      if (result.data.valid) {
        setVerifyFeedback({
          variant: 'success',
          title: 'Audit Hash Chain & HMAC Checkpoints Verified',
          message: `Verified ${result.data.verifiedCount} sequential audit entries up to sequence #${result.data.headSequence} with valid SHA-256 links and HMAC signatures.`,
        });
      } else {
        setVerifyFeedback({
          variant: 'error',
          title: 'Audit Integrity Violation Detected',
          message: result.data.errors.slice(0, 3).join(' | '),
        });
      }
    } else if (result.pendingBackend) {
      setVerifyFeedback({
        variant: 'warning',
        title: 'Backend Unavailable',
        message: result.message,
      });
    } else if (result.statusCode === 403) {
      setVerifyFeedback({
        variant: 'info',
        title: 'Administrator Privilege Required for Global Chain Verification',
        message: 'Standard users can inspect only their own scoped audit records. Global SHA-256/HMAC chain verification requires an active TrustVault administrator.',
      });
    } else {
      setVerifyFeedback({
        variant: 'error',
        title: 'Integrity Verification Failed',
        message: result.message,
      });
    }
  };

  const filteredLogs = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return auditLogs.filter((entry) => {
      if (actionFilter !== 'ALL' && entry.action !== actionFilter) return false;
      if (resultFilter !== 'ALL' && entry.result !== resultFilter) return false;
      if (!q) return true;
      return (
        entry.actorEmail.toLowerCase().includes(q) ||
        entry.documentName.toLowerCase().includes(q) ||
        entry.action.toLowerCase().includes(q) ||
        (entry.targetEmail || '').toLowerCase().includes(q) ||
        entry.details.toLowerCase().includes(q)
      );
    });
  }, [auditLogs, searchQuery, actionFilter, resultFilter]);

  const renderResultLabel = (result: AuditResult) => {
    if (result === 'SUCCESS') {
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-emerald-700">
          <CheckCircle2 className="w-3.5 h-3.5" aria-hidden="true" />
          <span>SUCCESS</span>
        </span>
      );
    }
    if (result === 'DENIED') {
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-red-700">
          <ShieldAlert className="w-3.5 h-3.5" aria-hidden="true" />
          <span>DENIED</span>
        </span>
      );
    }
    return (
      <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-amber-700">
        <AlertCircle className="w-3.5 h-3.5" aria-hidden="true" />
        <span>ERROR</span>
      </span>
    );
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
        <div>
          <h2 className="text-xl font-semibold text-slate-900">Tamper-Evident Audit Trail</h2>
          <p className="mt-1 text-sm text-slate-600">
            Read-only security log of document uploads, shares, views, downloads, revocations, and denied attempts.
          </p>
        </div>
        <div className="flex items-center gap-3">
          <span className="text-xs font-medium text-slate-500 whitespace-nowrap">
            Read-Only Interface
          </span>
          <button
            type="button"
            disabled={verifyBusy}
            onClick={() => void handleVerifyIntegrity()}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 disabled:opacity-50 rounded-md transition-colors whitespace-nowrap"
          >
            <ShieldCheck className="w-3.5 h-3.5 text-blue-600" aria-hidden="true" />
            <span>{verifyBusy ? 'Verifying...' : 'Verify Chain (Admin)'}</span>
          </button>
        </div>
      </div>

      {verifyFeedback && (
        <AlertBanner
          variant={verifyFeedback.variant}
          title={verifyFeedback.title}
          message={verifyFeedback.message}
          onDismiss={() => setVerifyFeedback(null)}
        />
      )}

      <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
        {/* Search and Filters */}
        <div className="px-6 py-4 border-b border-slate-200 grid grid-cols-1 md:grid-cols-12 gap-3 items-center">
          <div className="md:col-span-6 relative">
            <Search
              className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2"
              aria-hidden="true"
            />
            <input
              type="search"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Search actor, document, recipient, or details..."
              aria-label="Search audit events"
              className="w-full pl-9 pr-3.5 py-2 text-sm bg-white border border-slate-300 rounded-md text-slate-900 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-600/20 focus:border-blue-600"
            />
          </div>

          <div className="md:col-span-3">
            <select
              value={actionFilter}
              onChange={(e) => setActionFilter(e.target.value as 'ALL' | AuditAction)}
              aria-label="Filter by action"
              className="w-full px-3 py-2 text-sm bg-white border border-slate-300 rounded-md text-slate-900 focus:outline-none focus:ring-2 focus:ring-blue-600/20 focus:border-blue-600"
            >
              {ACTION_OPTIONS.map((opt) => (
                <option key={opt.value} value={opt.value}>
                  {opt.label}
                </option>
              ))}
            </select>
          </div>

          <div className="md:col-span-3">
            <select
              value={resultFilter}
              onChange={(e) => setResultFilter(e.target.value as 'ALL' | AuditResult)}
              aria-label="Filter by result"
              className="w-full px-3 py-2 text-sm bg-white border border-slate-300 rounded-md text-slate-900 focus:outline-none focus:ring-2 focus:ring-blue-600/20 focus:border-blue-600"
            >
              {RESULT_OPTIONS.map((opt) => (
                <option key={opt.value} value={opt.value}>
                  {opt.label}
                </option>
              ))}
            </select>
          </div>
        </div>

        {loading ? (
          <TableSkeleton rows={6} columns={6} />
        ) : filteredLogs.length === 0 ? (
          <EmptyState
            icon={<History className="w-5 h-5" />}
            title={auditLogs.length === 0 ? 'No audit events recorded yet' : 'No matching audit events'}
            description={
              auditLogs.length === 0
                ? 'Audit records are appended exclusively by server-side Cloud Functions and cannot be created or altered by clients.'
                : 'Adjust your search terms or filters to inspect other events.'
            }
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 bg-slate-50 text-xs font-medium text-slate-600">
                  <th className="px-6 py-3">Actor</th>
                  <th className="px-6 py-3">Action</th>
                  <th className="px-6 py-3">Document</th>
                  <th className="px-6 py-3">Timestamp</th>
                  <th className="px-6 py-3">Result</th>
                  <th className="px-6 py-3 text-right">Details</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 text-sm">
                {filteredLogs.map((entry) => (
                  <tr key={entry.id} className="hover:bg-slate-50 transition-colors">
                    <td className="px-6 py-3.5 text-slate-900 font-medium">{entry.actorEmail}</td>
                    <td className="px-6 py-3.5 font-mono text-xs text-slate-800 whitespace-nowrap">
                      {entry.action}
                    </td>
                    <td className="px-6 py-3.5 text-slate-700 max-w-xs truncate">
                      {entry.documentName || entry.documentId}
                    </td>
                    <td className="px-6 py-3.5 text-slate-600 font-mono text-xs tabular-nums whitespace-nowrap">
                      {formatDateTime(entry.timestamp)}
                    </td>
                    <td className="px-6 py-3.5 whitespace-nowrap">
                      {renderResultLabel(entry.result)}
                    </td>
                    <td className="px-6 py-3.5 text-right whitespace-nowrap">
                      <button
                        type="button"
                        onClick={() => setSelectedEvent(entry)}
                        className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded transition-colors"
                      >
                        <Eye className="w-3.5 h-3.5" aria-hidden="true" />
                        <span>Inspect</span>
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <ModalDialog
        open={Boolean(selectedEvent)}
        onClose={() => setSelectedEvent(null)}
        title="Security Event Details"
        description="Immutable server-generated audit entry."
      >
        {selectedEvent && (
          <dl className="space-y-3 text-sm">
            <div className="grid grid-cols-3 gap-2 py-2 border-b border-slate-100">
              <dt className="text-slate-500">Event ID</dt>
              <dd className="col-span-2 font-mono text-xs text-slate-900 break-all">
                {selectedEvent.id}
              </dd>
            </div>
            <div className="grid grid-cols-3 gap-2 py-2 border-b border-slate-100">
              <dt className="text-slate-500">Actor</dt>
              <dd className="col-span-2 text-slate-900">
                {selectedEvent.actorEmail}{' '}
                <span className="block font-mono text-xs text-slate-500 mt-0.5">
                  UID: {selectedEvent.actorUid}
                </span>
              </dd>
            </div>
            <div className="grid grid-cols-3 gap-2 py-2 border-b border-slate-100">
              <dt className="text-slate-500">Action & Result</dt>
              <dd className="col-span-2 font-mono text-xs text-slate-900">
                {selectedEvent.action} · {selectedEvent.result}
              </dd>
            </div>
            <div className="grid grid-cols-3 gap-2 py-2 border-b border-slate-100">
              <dt className="text-slate-500">Document</dt>
              <dd className="col-span-2 text-slate-900">
                {selectedEvent.documentName}
                <span className="block font-mono text-xs text-slate-500 mt-0.5">
                  ID: {selectedEvent.documentId}
                </span>
              </dd>
            </div>
            {selectedEvent.targetEmail && (
              <div className="grid grid-cols-3 gap-2 py-2 border-b border-slate-100">
                <dt className="text-slate-500">Target Recipient</dt>
                <dd className="col-span-2 text-slate-900">{selectedEvent.targetEmail}</dd>
              </div>
            )}
            <div className="grid grid-cols-3 gap-2 py-2 border-b border-slate-100">
              <dt className="text-slate-500">Timestamp</dt>
              <dd className="col-span-2 font-mono text-xs tabular-nums text-slate-900">
                {formatDateTime(selectedEvent.timestamp)}
              </dd>
            </div>
            <div className="grid grid-cols-3 gap-2 py-2 border-b border-slate-100">
              <dt className="text-slate-500">Details</dt>
              <dd className="col-span-2 text-slate-700">{selectedEvent.details}</dd>
            </div>
            <div className="grid grid-cols-3 gap-2 py-2 border-b border-slate-100">
              <dt className="text-slate-500">Sequence</dt>
              <dd className="col-span-2 font-mono text-xs tabular-nums text-slate-900">
                {typeof selectedEvent.sequenceNumber === 'number'
                  ? `#${selectedEvent.sequenceNumber}`
                  : '—'}
              </dd>
            </div>
            <div className="grid grid-cols-3 gap-2 py-2">
              <dt className="text-slate-500">Chain & Checkpoint</dt>
              <dd className="col-span-2 font-mono text-xs text-slate-700 break-all">
                {selectedEvent.entryHash}
                {selectedEvent.prevHash && (
                  <span className="block text-slate-400 mt-1">
                    Prev: {selectedEvent.prevHash}
                  </span>
                )}
                {selectedEvent.checkpointMac && (
                  <span className="block text-slate-500 mt-1">
                    MAC: {selectedEvent.checkpointMac}
                  </span>
                )}
              </dd>
            </div>
          </dl>
        )}
      </ModalDialog>
    </div>
  );
}
