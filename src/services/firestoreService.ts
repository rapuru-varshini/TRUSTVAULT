import { User } from 'firebase/auth';
import {
  collection,
  doc,
  getDoc,
  limit,
  onSnapshot,
  query,
  serverTimestamp,
  setDoc,
  Timestamp,
  Unsubscribe,
  updateDoc,
  where,
} from 'firebase/firestore';
import { db } from '../firebase/config';
import { handleFirestoreError, OperationType } from '../firebase/errorHandling';
import {
  AuditLogEntry,
  BLUEPRINT_LIMITS,
  DocumentRecord,
  SharePermission,
  UserProfile,
} from '../types/trustvault';

export function toIsoTimestamp(value: unknown): string {
  if (!value) return '';
  if (value instanceof Timestamp) {
    return value.toDate().toISOString();
  }
  if (typeof value === 'object' && value !== null && 'toDate' in value && typeof (value as { toDate: () => Date }).toDate === 'function') {
    return (value as { toDate: () => Date }).toDate().toISOString();
  }
  if (typeof value === 'string') return value;
  return '';
}

function toEpochMs(value: unknown): number {
  const iso = toIsoTimestamp(value);
  if (!iso) return 0;
  const parsed = Date.parse(iso);
  return Number.isNaN(parsed) ? 0 : parsed;
}

export async function fetchUserProfile(uid: string): Promise<UserProfile | null> {
  if (!uid || !BLUEPRINT_LIMITS.VALID_ID_REGEX.test(uid)) return null;
  const path = `users/${uid}`;
  try {
    const snap = await getDoc(doc(db, 'users', uid));
    if (!snap.exists()) return null;
    return snap.data() as UserProfile;
  } catch (error) {
    handleFirestoreError(error, OperationType.GET, path);
  }
}

export async function syncVerifiedUserProfile(user: User): Promise<UserProfile | null> {
  if (!user.emailVerified || !user.email) return null;
  if (!BLUEPRINT_LIMITS.VALID_ID_REGEX.test(user.uid)) return null;

  const path = `users/${user.uid}`;
  const fullName = (user.displayName || user.email.split('@')[0] || 'TrustVault User')
    .trim()
    .slice(0, BLUEPRINT_LIMITS.MAX_FULL_NAME_LENGTH);
  const email = user.email.trim().slice(0, BLUEPRINT_LIMITS.MAX_EMAIL_LENGTH);

  try {
    const ref = doc(db, 'users', user.uid);
    const existingSnap = await getDoc(ref);
    if (!existingSnap.exists()) {
      await setDoc(ref, {
        uid: user.uid,
        fullName,
        email,
        createdAt: serverTimestamp(),
        updatedAt: serverTimestamp(),
      });
    } else {
      const current = existingSnap.data() as Partial<UserProfile>;
      if (current.fullName !== fullName) {
        await updateDoc(ref, {
          fullName,
          updatedAt: serverTimestamp(),
        });
      }
    }
    const updatedSnap = await getDoc(ref);
    return updatedSnap.exists() ? (updatedSnap.data() as UserProfile) : null;
  } catch (error) {
    handleFirestoreError(error, OperationType.WRITE, path);
  }
}

export async function updateVerifiedUserFullName(user: User, fullName: string): Promise<void> {
  if (!user.emailVerified) {
    throw new Error('Verify your email address before updating your Firestore profile.');
  }
  const cleanName = fullName.trim().slice(0, BLUEPRINT_LIMITS.MAX_FULL_NAME_LENGTH);
  if (!cleanName) {
    throw new Error('Full name cannot be empty.');
  }

  const path = `users/${user.uid}`;
  try {
    const ref = doc(db, 'users', user.uid);
    const existingSnap = await getDoc(ref);
    if (!existingSnap.exists() && user.email) {
      await setDoc(ref, {
        uid: user.uid,
        fullName: cleanName,
        email: user.email.trim().slice(0, BLUEPRINT_LIMITS.MAX_EMAIL_LENGTH),
        createdAt: serverTimestamp(),
        updatedAt: serverTimestamp(),
      });
    } else {
      await updateDoc(ref, {
        fullName: cleanName,
        updatedAt: serverTimestamp(),
      });
    }
  } catch (error) {
    handleFirestoreError(error, OperationType.UPDATE, path);
  }
}

export function subscribeOwnedDocuments(
  uid: string,
  onData: (docs: DocumentRecord[]) => void,
  onError: (err: Error) => void
): Unsubscribe {
  const path = 'documents';
  const q = query(
    collection(db, path),
    where('ownerId', '==', uid),
    limit(50)
  );

  return onSnapshot(
    q,
    (snapshot) => {
      const items = snapshot.docs
        .map((d) => ({ ...(d.data() as DocumentRecord), id: d.id }))
        .filter((d) => d.status === 'ACTIVE')
        .sort((a, b) => toEpochMs(b.createdAt) - toEpochMs(a.createdAt));
      onData(items);
    },
    (error) => {
      try {
        handleFirestoreError(error, OperationType.LIST, path);
      } catch (wrapped) {
        onError(wrapped instanceof Error ? wrapped : new Error(String(wrapped)));
      }
    }
  );
}

export function subscribeSharedWithMe(
  email: string,
  onData: (shares: SharePermission[]) => void,
  onError: (err: Error) => void
): Unsubscribe {
  const path = 'shares';
  const normalizedEmail = email.trim().toLowerCase();
  const q = query(
    collection(db, path),
    where('recipientEmail', '==', normalizedEmail),
    where('status', '==', 'ACTIVE'),
    limit(50)
  );

  return onSnapshot(
    q,
    (snapshot) => {
      const items = snapshot.docs
        .map((d) => ({ ...(d.data() as SharePermission), id: d.id }))
        .sort((a, b) => toEpochMs(b.createdAt) - toEpochMs(a.createdAt));
      onData(items);
    },
    (error) => {
      try {
        handleFirestoreError(error, OperationType.LIST, path);
      } catch (wrapped) {
        onError(wrapped instanceof Error ? wrapped : new Error(String(wrapped)));
      }
    }
  );
}

export function subscribeSharesByOwner(
  uid: string,
  onData: (shares: SharePermission[]) => void,
  onError: (err: Error) => void
): Unsubscribe {
  const path = 'shares';
  const q = query(
    collection(db, path),
    where('ownerId', '==', uid),
    limit(100)
  );

  return onSnapshot(
    q,
    (snapshot) => {
      const items = snapshot.docs
        .map((d) => ({ ...(d.data() as SharePermission), id: d.id }))
        .sort((a, b) => toEpochMs(b.createdAt) - toEpochMs(a.createdAt));
      onData(items);
    },
    (error) => {
      try {
        handleFirestoreError(error, OperationType.LIST, path);
      } catch (wrapped) {
        onError(wrapped instanceof Error ? wrapped : new Error(String(wrapped)));
      }
    }
  );
}

export function subscribeAuditLogs(
  uid: string,
  onData: (logs: AuditLogEntry[]) => void,
  onError: (err: Error) => void
): Unsubscribe {
  const path = 'auditLogs';
  const ownerLogs = new Map<string, AuditLogEntry>();
  const actorLogs = new Map<string, AuditLogEntry>();

  const emitMerged = () => {
    const merged = new Map<string, AuditLogEntry>([...ownerLogs, ...actorLogs]);
    const sorted = Array.from(merged.values()).sort((a, b) => {
      const seqA = typeof a.sequenceNumber === 'number' ? a.sequenceNumber : 0;
      const seqB = typeof b.sequenceNumber === 'number' ? b.sequenceNumber : 0;
      if (seqA !== seqB) return seqB - seqA;
      return toEpochMs(b.timestamp) - toEpochMs(a.timestamp);
    });
    onData(sorted);
  };

  const qOwner = query(
    collection(db, path),
    where('ownerId', '==', uid),
    limit(100)
  );
  const qActor = query(
    collection(db, path),
    where('actorUid', '==', uid),
    limit(100)
  );

  const unsubOwner = onSnapshot(
    qOwner,
    (snapshot) => {
      ownerLogs.clear();
      snapshot.docs.forEach((d) => {
        ownerLogs.set(d.id, { ...(d.data() as AuditLogEntry), id: d.id });
      });
      emitMerged();
    },
    (error) => {
      try {
        handleFirestoreError(error, OperationType.LIST, path);
      } catch (wrapped) {
        onError(wrapped instanceof Error ? wrapped : new Error(String(wrapped)));
      }
    }
  );

  const unsubActor = onSnapshot(
    qActor,
    (snapshot) => {
      actorLogs.clear();
      snapshot.docs.forEach((d) => {
        actorLogs.set(d.id, { ...(d.data() as AuditLogEntry), id: d.id });
      });
      emitMerged();
    },
    (error) => {
      try {
        handleFirestoreError(error, OperationType.LIST, path);
      } catch (wrapped) {
        onError(wrapped instanceof Error ? wrapped : new Error(String(wrapped)));
      }
    }
  );

  return () => {
    unsubOwner();
    unsubActor();
  };
}
