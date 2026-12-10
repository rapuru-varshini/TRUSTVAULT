import { toIsoTimestamp } from '../services/firestoreService';

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB'];
  const idx = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
  const value = bytes / Math.pow(1024, idx);
  return `${idx === 0 ? value.toFixed(0) : value.toFixed(1)} ${units[idx]}`;
}

export function formatDateTime(value: unknown): string {
  const iso = toIsoTimestamp(value);
  if (!iso) return '—';
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return '—';
  return new Intl.DateTimeFormat('en-US', {
    year: 'numeric',
    month: 'short',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
  }).format(date);
}

export function formatShortDate(value: unknown): string {
  const iso = toIsoTimestamp(value);
  if (!iso) return '—';
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return '—';
  return new Intl.DateTimeFormat('en-US', {
    year: 'numeric',
    month: 'short',
    day: '2-digit',
  }).format(date);
}

export function getFileTypeLabel(mimeType: string, fileName: string): string {
  const ext = fileName.includes('.') ? fileName.split('.').pop()?.toUpperCase() : '';
  if (mimeType === 'application/pdf' || ext === 'PDF') return 'PDF Document';
  if (mimeType.includes('word') || ext === 'DOC' || ext === 'DOCX') return 'Word Document';
  if (mimeType.includes('spreadsheet') || mimeType.includes('excel') || ext === 'XLSX' || ext === 'CSV') {
    return 'Spreadsheet';
  }
  if (mimeType.startsWith('image/')) return `${ext || 'Image'} File`;
  if (mimeType === 'text/plain' || ext === 'TXT') return 'Plain Text';
  return ext ? `${ext} File` : 'Confidential File';
}

export function validateEmail(email: string): string | null {
  const trimmed = email.trim();
  if (!trimmed) return 'Email address is required.';
  if (trimmed.length > 254) return 'Email address must be 254 characters or fewer.';
  const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
  if (!emailRegex.test(trimmed)) return 'Enter a valid email address.';
  return null;
}

export function validatePassword(password: string, requireStrength = false): string | null {
  if (!password) return 'Password is required.';
  if (password.length < 8) return 'Password must be at least 8 characters long.';
  if (requireStrength) {
    if (!/[A-Z]/.test(password) || !/[a-z]/.test(password) || !/[0-9]/.test(password)) {
      return 'Include at least one uppercase letter, one lowercase letter, and one number.';
    }
  }
  return null;
}
