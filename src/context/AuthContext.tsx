import React, { createContext, useContext, useEffect, useState } from 'react';
import {
  createUserWithEmailAndPassword,
  onAuthStateChanged,
  reload,
  sendEmailVerification,
  signInWithEmailAndPassword,
  signOut,
  updateProfile,
  User,
} from 'firebase/auth';
import { auth } from '../firebase/config';
import {
  fetchUserProfile,
  syncVerifiedUserProfile,
  updateVerifiedUserFullName,
} from '../services/firestoreService';
import {
  clearServerSession,
  createServerSession,
  getServerSession,
  recordLoginAudit,
} from '../services/functionsClient';
import { UserProfile } from '../types/trustvault';

interface AuthContextValue {
  user: User | null;
  userProfile: UserProfile | null;
  authReady: boolean;
  profileLoading: boolean;
  loginAuditWarning: string | null;
  dismissLoginAuditWarning: () => void;
  login: (email: string, password: string) => Promise<void>;
  register: (fullName: string, email: string, password: string) => Promise<void>;
  logout: () => Promise<void>;
  resendVerification: () => Promise<void>;
  refreshVerification: () => Promise<boolean>;
  updateDisplayName: (fullName: string) => Promise<void>;
}

const AuthContext = createContext<AuthContextValue | null>(null);

let serverSessionLoginInProgress = false;

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const [user, setUser] = useState<User | null>(null);
  const [userProfile, setUserProfile] = useState<UserProfile | null>(null);
  const [authReady, setAuthReady] = useState(false);
  const [profileLoading, setProfileLoading] = useState(false);
  const [loginAuditWarning, setLoginAuditWarning] = useState<string | null>(null);

  useEffect(() => {
    const unsubscribe = onAuthStateChanged(auth, async (firebaseUser) => {
      setUser(firebaseUser);

      if (!firebaseUser) {
        setUserProfile(null);
        setAuthReady(true);
        return;
      }

      setProfileLoading(true);

      try {
        if (firebaseUser.emailVerified) {
          if (!serverSessionLoginInProgress) {
            const session = await getServerSession();

            if (!session || session.user.uid !== firebaseUser.uid) {
              setUser(null);
              setUserProfile(null);
              await signOut(auth);
              return;
            }
          }

          const synced = await syncVerifiedUserProfile(firebaseUser);
          setUserProfile(synced);
        } else {
          const existing = await fetchUserProfile(firebaseUser.uid);
          setUserProfile(existing);
        }
      } catch {
        setUserProfile(null);
      } finally {
        setProfileLoading(false);
        setAuthReady(true);
      }
    });

    return unsubscribe;
  }, []);
  const login = async (email: string, password: string) => {
    serverSessionLoginInProgress = true;

    try {
      const credential = await signInWithEmailAndPassword(auth, email.trim(), password);

      if (!credential.user.emailVerified) {
        setLoginAuditWarning(null);
        return;
      }

      const idToken = await credential.user.getIdToken(true);
      await createServerSession(idToken);

      const loginAttemptId =
        typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function'
          ? crypto.randomUUID()
          : `${Date.now()}_${Math.random().toString(36).slice(2, 12)}`;

      const auditResult = await recordLoginAudit({ loginAttemptId });

      if (auditResult.ok) {
        setLoginAuditWarning(null);
      } else {
        setLoginAuditWarning(
          `Signed in, but the LOGIN security audit event was NOT recorded (${auditResult.message}).`
        );
      }
    } catch (error) {
      await clearServerSession().catch(() => undefined);
      throw error;
    } finally {
      serverSessionLoginInProgress = false;
    }
  };
  const register = async (fullName: string, email: string, password: string) => {
    const credential = await createUserWithEmailAndPassword(auth, email.trim(), password);
    await updateProfile(credential.user, { displayName: fullName.trim() });
    await sendEmailVerification(credential.user);
    setUser(auth.currentUser);
  };

  const logout = async () => {
    setLoginAuditWarning(null);
    try {
      await clearServerSession();
    } finally {
      await signOut(auth);
    }
  };
  const resendVerification = async () => {
    if (!auth.currentUser) {
      throw new Error('No authenticated user session found.');
    }
    await sendEmailVerification(auth.currentUser);
  };

  const refreshVerification = async (): Promise<boolean> => {
    if (!auth.currentUser) return false;
    await reload(auth.currentUser);
    const refreshed = auth.currentUser;
    setUser(refreshed);

    if (refreshed.emailVerified) {
      serverSessionLoginInProgress = true;
      try {
        const idToken = await refreshed.getIdToken(true);
        await createServerSession(idToken);
        const synced = await syncVerifiedUserProfile(refreshed);
        setUserProfile(synced);
        return true;
      } finally {
        serverSessionLoginInProgress = false;
      }
    }

    return false;
  };
  const updateDisplayName = async (fullName: string) => {
    if (!auth.currentUser) {
      throw new Error('No authenticated user session found.');
    }
    const trimmed = fullName.trim();
    await updateProfile(auth.currentUser, { displayName: trimmed });
    if (auth.currentUser.emailVerified) {
      await updateVerifiedUserFullName(auth.currentUser, trimmed);
      const refreshedProfile = await fetchUserProfile(auth.currentUser.uid);
      setUserProfile(refreshedProfile);
    }
    setUser(auth.currentUser);
  };

  return (
    <AuthContext.Provider
      value={{
        user,
        userProfile,
        authReady,
        profileLoading,
        loginAuditWarning,
        dismissLoginAuditWarning: () => setLoginAuditWarning(null),
        login,
        register,
        logout,
        resendVerification,
        refreshVerification,
        updateDisplayName,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) {
    throw new Error('useAuth must be used within AuthProvider');
  }
  return ctx;
}
