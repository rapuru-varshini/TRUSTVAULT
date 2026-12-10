import React, { useRef, useState } from 'react';
import { CheckCircle2, FileUp, Loader2, Upload } from 'lucide-react';
import { uploadDocumentSecure, type UploadProgressStage } from '../../services/functionsClient';
import { BLUEPRINT_LIMITS } from '../../types/trustvault';
import { formatBytes, getFileTypeLabel } from '../../utils/formatters';
import { AlertBanner } from '../ui/AlertBanner';
import { ModalDialog } from '../ui/ModalDialog';

interface UploadDocumentModalProps {
  open: boolean;
  emailVerified: boolean;
  onClose: () => void;
}

const MAX_CLIENT_FILE_BYTES = 50 * 1024 * 1024; // 50 MB validation limit

const UPLOAD_STAGE_STEPS: Array<{
  key: UploadProgressStage;
  label: string;
  buttonText: string;
}> = [
  {
    key: 'requesting',
    label: '1. Verify identity & reserve upload session',
    buttonText: 'Requesting Upload Session...',
  },
  {
    key: 'uploading',
    label: '2. Stream document bytes to private R2 storage',
    buttonText: 'Uploading to Private Storage...',
  },
  {
    key: 'confirming',
    label: '3. Verify stored object & record HMAC audit event',
    buttonText: 'Confirming & Auditing Upload...',
  },
];

export function UploadDocumentModal({
  open,
  emailVerified,
  onClose,
}: UploadDocumentModalProps) {
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const [uploadStage, setUploadStage] = useState<'idle' | UploadProgressStage>('idle');
  const [feedback, setFeedback] = useState<{
    variant: 'info' | 'success' | 'warning' | 'error';
    title: string;
    message: string;
  } | null>(null);

  const resetAndClose = () => {
    if (submitting) return;
    setSelectedFile(null);
    setUploadStage('idle');
    setFeedback(null);
    if (fileInputRef.current) fileInputRef.current.value = '';
    onClose();
  };

  const handleFileChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    setFeedback(null);
    const file = e.target.files?.[0] || null;
    if (!file) {
      setSelectedFile(null);
      return;
    }

    if (file.name.length > BLUEPRINT_LIMITS.MAX_FILE_NAME_LENGTH) {
      setFeedback({
        variant: 'error',
        title: 'File name too long',
        message: `File name must be ${BLUEPRINT_LIMITS.MAX_FILE_NAME_LENGTH} characters or fewer.`,
      });
      setSelectedFile(null);
      return;
    }

    if (file.size === 0) {
      setFeedback({
        variant: 'error',
        title: 'Empty file rejected',
        message: 'Select a non-empty confidential document to upload.',
      });
      setSelectedFile(null);
      return;
    }

    if (file.size > MAX_CLIENT_FILE_BYTES) {
      setFeedback({
        variant: 'error',
        title: 'File exceeds size limit',
        message: 'Maximum supported file size is 50 MB per confidential document.',
      });
      setSelectedFile(null);
      return;
    }

    setSelectedFile(file);
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!emailVerified) {
      setFeedback({
        variant: 'warning',
        title: 'Email Verification Required',
        message: 'Verify your email address before initiating confidential document uploads.',
      });
      return;
    }
    if (!selectedFile) {
      setFeedback({
        variant: 'error',
        title: 'No file selected',
        message: 'Choose a document from your device before submitting.',
      });
      return;
    }

    setSubmitting(true);
    setUploadStage('requesting');
    setFeedback(null);

    const result = await uploadDocumentSecure(selectedFile, (stage) => {
      setUploadStage(stage);
    });

    setSubmitting(false);
    setUploadStage('idle');

    if (result.ok) {
      setSelectedFile(null);
      if (fileInputRef.current) fileInputRef.current.value = '';
      setFeedback({
        variant: 'success',
        title: 'Document Uploaded Securely',
        message: result.message,
      });
    } else if (result.pendingBackend) {
      setFeedback({
        variant: 'warning',
        title: `Endpoint Not Deployed: ${result.functionName}`,
        message: result.message,
      });
    } else {
      const codeSuffix = result.errorCode ? ` (${result.errorCode})` : '';
      setFeedback({
        variant: 'error',
        title: `Upload Failed${codeSuffix}`,
        message: `[${result.functionName}] ${result.message}`,
      });
    }
  };

  const activeStageIndex = UPLOAD_STAGE_STEPS.findIndex((s) => s.key === uploadStage);
  const submitButtonLabel =
    activeStageIndex >= 0
      ? UPLOAD_STAGE_STEPS[activeStageIndex].buttonText
      : 'Upload to Vault';

  return (
    <ModalDialog
      open={open}
      onClose={resetAndClose}
      title="Upload Confidential Document"
      description="Files are routed exclusively through the authenticated backend to private Cloudflare R2 storage. No public or presigned URLs are created."
    >
      <form onSubmit={handleSubmit} className="space-y-5">
        {feedback && (
          <AlertBanner
            variant={feedback.variant}
            title={feedback.title}
            message={feedback.message}
          />
        )}

        <div>
          <label
            htmlFor="vault-file-input"
            className="block text-sm font-medium text-slate-700 mb-2"
          >
            Select document
          </label>
          <div className="border border-dashed border-slate-300 rounded-lg p-6 text-center bg-slate-50/70">
            <FileUp className="w-6 h-6 text-slate-500 mx-auto" aria-hidden="true" />
            <p className="mt-2 text-sm text-slate-700 font-medium">
              {selectedFile ? selectedFile.name : 'Choose a file to inspect and prepare for upload'}
            </p>
            <p className="mt-1 text-xs text-slate-500">
              {selectedFile
                ? `${getFileTypeLabel(selectedFile.type || '', selectedFile.name)} · ${formatBytes(selectedFile.size)}`
                : 'PDF, Office documents, CSV, text, or images up to 50 MB'}
            </p>
            <input
              ref={fileInputRef}
              id="vault-file-input"
              type="file"
              disabled={submitting}
              onChange={handleFileChange}
              className="sr-only"
            />
            <button
              type="button"
              disabled={submitting}
              onClick={() => fileInputRef.current?.click()}
              className="mt-4 inline-flex items-center px-3.5 py-2 text-xs font-semibold text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 disabled:opacity-50 rounded-md transition-colors"
            >
              Browse Files
            </button>
          </div>
        </div>

        {submitting && (
          <div
            aria-live="polite"
            className="rounded-md border border-blue-200 bg-blue-50/60 px-4 py-3 space-y-2"
          >
            <p className="text-xs font-semibold text-blue-900">Upload Progress</p>
            <ul className="space-y-1.5">
              {UPLOAD_STAGE_STEPS.map((step, idx) => {
                const isDone = activeStageIndex > idx;
                const isActive = activeStageIndex === idx;
                return (
                  <li
                    key={step.key}
                    className={`flex items-center gap-2 text-xs ${
                      isActive
                        ? 'text-blue-900 font-medium'
                        : isDone
                        ? 'text-emerald-700'
                        : 'text-slate-500'
                    }`}
                  >
                    {isDone ? (
                      <CheckCircle2 className="w-3.5 h-3.5 text-emerald-600 shrink-0" aria-hidden="true" />
                    ) : isActive ? (
                      <Loader2 className="w-3.5 h-3.5 text-blue-600 animate-spin shrink-0" aria-hidden="true" />
                    ) : (
                      <span className="w-3.5 h-3.5 inline-block text-center text-slate-400 shrink-0">
                        ·
                      </span>
                    )}
                    <span>{step.label}</span>
                  </li>
                );
              })}
            </ul>
          </div>
        )}

        <div className="flex items-center justify-end gap-3 pt-2 border-t border-slate-200">
          <button
            type="button"
            disabled={submitting}
            onClick={resetAndClose}
            className="px-4 py-2 text-sm font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 disabled:opacity-50 rounded-md transition-colors"
          >
            Cancel
          </button>
          <button
            type="submit"
            disabled={submitting || !selectedFile}
            className="inline-flex items-center gap-2 px-4 py-2 text-sm font-medium text-white bg-blue-600 hover:bg-blue-700 disabled:opacity-50 rounded-md transition-colors"
          >
            <Upload className="w-4 h-4" aria-hidden="true" />
            <span>{submitButtonLabel}</span>
          </button>
        </div>
      </form>
    </ModalDialog>
  );
}
