import React, { useEffect, useState } from 'react';
import { CheckCircle2, Clock, LogOut, Save } from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { firebaseProjectConfig } from '../firebase/config';
import { BLUEPRINT_LIMITS } from '../types/trustvault';
import { AlertBanner } from '../components/ui/AlertBanner';

export function ProfilePage() {
  const {
    user,
    userProfile,
    logout,
    resendVerification,
    refreshVerification,
    updateDisplayName,
  } = useAuth();

  const resolvedName = userProfile?.fullName || user?.displayName || '';
  const [fullName, setFullName] = useState(resolvedName);
  const [isDirty, setIsDirty] = useState(false);
  const [saving, setSaving] = useState(false);
  const [verifyBusy, setVerifyBusy] = useState(false);
  const [feedback, setFeedback] = useState<{
    variant: 'info' | 'success' | 'warning' | 'error';
    title: string;
    message: string;
  } | null>(null);

  useEffect(() => {
    if (!isDirty && resolvedName) {
      setFullName(resolvedName);
    }
  }, [resolvedName, isDirty]);

  const handleSaveName = async (e: React.FormEvent) => {
    e.preventDefault();
    setFeedback(null);
    const trimmed = fullName.trim();
    if (!trimmed) {
      setFeedback({
        variant: 'error',
        title: 'Invalid Name',
        message: 'Full name cannot be empty.',
      });
      return;
    }
    if (trimmed.length > BLUEPRINT_LIMITS.MAX_FULL_NAME_LENGTH) {
      setFeedback({
        variant: 'error',
        title: 'Name Too Long',
        message: `Full name must be ${BLUEPRINT_LIMITS.MAX_FULL_NAME_LENGTH} characters or fewer.`,
      });
      return;
    }

    setSaving(true);
    try {
      await updateDisplayName(trimmed);
      setIsDirty(false);
      setFeedback({
        variant: 'success',
        title: 'Profile Updated',
        message: user?.emailVerified
          ? 'Your display name has been updated in Firebase Auth and Firestore.'
          : 'Display name updated in Firebase Auth. Verify your email to sync to Firestore.',
      });
    } catch (error) {
      setFeedback({
        variant: 'error',
        title: 'Update Failed',
        message: error instanceof Error ? error.message : 'Unable to update profile.',
      });
    } finally {
      setSaving(false);
    }
  };

  const handleResendVerification = async () => {
    setVerifyBusy(true);
    setFeedback(null);
    try {
      await resendVerification();
      setFeedback({
        variant: 'info',
        title: 'Verification Email Dispatched',
        message: 'Check your inbox for the Firebase verification link, then click Refresh Status.',
      });
    } catch (error) {
      setFeedback({
        variant: 'error',
        title: 'Failed to Send Verification',
        message: error instanceof Error ? error.message : 'Could not send verification email.',
      });
    } finally {
      setVerifyBusy(false);
    }
  };

  const handleRefreshStatus = async () => {
    setVerifyBusy(true);
    setFeedback(null);
    try {
      const verified = await refreshVerification();
      setFeedback({
        variant: verified ? 'success' : 'warning',
        title: verified ? 'Email Verified' : 'Still Unverified',
        message: verified
          ? 'Your email verification is confirmed and your Firestore profile is synchronized.'
          : 'Your email is not verified yet. Complete the link in your inbox first.',
      });
    } catch (error) {
      setFeedback({
        variant: 'error',
        title: 'Refresh Failed',
        message: error instanceof Error ? error.message : 'Could not refresh status.',
      });
    } finally {
      setVerifyBusy(false);
    }
  };

  return (
    <div className="space-y-6 max-w-3xl">
      <div>
        <h2 className="text-xl font-semibold text-slate-900">Profile & Account Security</h2>
        <p className="mt-1 text-sm text-slate-600">
          Review your Firebase Authentication identity, verification status, and session details.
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

      {/* User Information Form */}
      <section className="bg-white border border-slate-200 rounded-lg p-6">
        <h3 className="text-base font-semibold text-slate-900">User Information</h3>
        <form onSubmit={handleSaveName} className="mt-5 space-y-5">
          <div>
            <label htmlFor="profile-fullname" className="block text-sm font-medium text-slate-700">
              Full name
            </label>
            <input
              id="profile-fullname"
              type="text"
              value={fullName}
              onChange={(e) => {
                setFullName(e.target.value);
                setIsDirty(true);
              }}
              className="mt-1.5 block w-full max-w-md px-3.5 py-2 text-sm bg-white border border-slate-300 rounded-md text-slate-900 focus:outline-none focus:ring-2 focus:ring-blue-600/20 focus:border-blue-600"
            />
          </div>

          <div>
            <span className="block text-sm font-medium text-slate-700">Email address</span>
            <p className="mt-1.5 text-sm text-slate-900">{user?.email || '—'}</p>
            <div className="mt-2 flex items-center gap-3 flex-wrap">
              {user?.emailVerified ? (
                <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-emerald-700">
                  <CheckCircle2 className="w-4 h-4" aria-hidden="true" />
                  <span>Email Verified</span>
                </span>
              ) : (
                <>
                  <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-amber-700">
                    <Clock className="w-4 h-4" aria-hidden="true" />
                    <span>Verification Pending</span>
                  </span>
                  <button
                    type="button"
                    disabled={verifyBusy}
                    onClick={() => void handleResendVerification()}
                    className="text-xs font-semibold text-blue-600 hover:text-blue-700 underline underline-offset-2 disabled:opacity-60"
                  >
                    Resend Verification Email
                  </button>
                  <button
                    type="button"
                    disabled={verifyBusy}
                    onClick={() => void handleRefreshStatus()}
                    className="text-xs font-semibold text-slate-700 hover:text-slate-900 underline underline-offset-2 disabled:opacity-60"
                  >
                    Refresh Status
                  </button>
                </>
              )}
            </div>
          </div>

          <div className="pt-2">
            <button
              type="submit"
              disabled={saving}
              className="inline-flex items-center gap-2 px-4 py-2 text-sm font-medium text-white bg-blue-600 hover:bg-blue-700 disabled:opacity-60 rounded-md transition-colors"
            >
              <Save className="w-4 h-4" aria-hidden="true" />
              <span>{saving ? 'Saving...' : 'Save Changes'}</span>
            </button>
          </div>
        </form>
      </section>

      {/* Account Technical Details */}
      <section className="bg-white border border-slate-200 rounded-lg p-6">
        <h3 className="text-base font-semibold text-slate-900">Account Details</h3>
        <dl className="mt-4 divide-y divide-slate-200 text-sm">
          <div className="py-3 grid grid-cols-1 sm:grid-cols-3 gap-2">
            <dt className="text-slate-500">User UID</dt>
            <dd className="sm:col-span-2 font-mono text-xs text-slate-900 break-all">
              {user?.uid || '—'}
            </dd>
          </div>
          <div className="py-3 grid grid-cols-1 sm:grid-cols-3 gap-2">
            <dt className="text-slate-500">Account Created</dt>
            <dd className="sm:col-span-2 font-mono text-xs text-slate-900 tabular-nums">
              {user?.metadata.creationTime || '—'}
            </dd>
          </div>
          <div className="py-3 grid grid-cols-1 sm:grid-cols-3 gap-2">
            <dt className="text-slate-500">Last Sign-In</dt>
            <dd className="sm:col-span-2 font-mono text-xs text-slate-900 tabular-nums">
              {user?.metadata.lastSignInTime || '—'}
            </dd>
          </div>
          <div className="py-3 grid grid-cols-1 sm:grid-cols-3 gap-2">
            <dt className="text-slate-500">Firebase Project</dt>
            <dd className="sm:col-span-2 font-mono text-xs text-slate-900">
              {firebaseProjectConfig.projectId}
            </dd>
          </div>
          <div className="py-3 grid grid-cols-1 sm:grid-cols-3 gap-2">
            <dt className="text-slate-500">Firestore Profile Sync</dt>
            <dd className="sm:col-span-2 text-slate-900">
              {userProfile ? 'Synchronized' : 'Pending email verification'}
            </dd>
          </div>
        </dl>

        <div className="mt-6 pt-5 border-t border-slate-200 flex items-center justify-between gap-4">
          <div>
            <p className="text-sm font-medium text-slate-900">End Session</p>
            <p className="text-xs text-slate-500">
              Sign out from TrustVault on this browser.
            </p>
          </div>
          <button
            type="button"
            onClick={() => void logout()}
            className="inline-flex items-center gap-2 px-4 py-2 text-sm font-medium text-red-700 bg-red-50 hover:bg-red-100 rounded-md transition-colors whitespace-nowrap"
          >
            <LogOut className="w-4 h-4" aria-hidden="true" />
            <span>Sign Out</span>
          </button>
        </div>
      </section>
    </div>
  );
}
