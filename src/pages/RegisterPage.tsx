import React, { useState } from 'react';
import { Eye, EyeOff, Shield, UserPlus } from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { getReadableAuthError } from '../firebase/errorHandling';
import { BLUEPRINT_LIMITS } from '../types/trustvault';
import { validateEmail, validatePassword } from '../utils/formatters';
import { AlertBanner } from '../components/ui/AlertBanner';

interface RegisterPageProps {
  onSwitchToLogin: () => void;
}

export function RegisterPage({ onSwitchToLogin }: RegisterPageProps) {
  const { register } = useAuth();
  const [fullName, setFullName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [fieldErrors, setFieldErrors] = useState<{
    fullName?: string;
    email?: string;
    password?: string;
  }>({});
  const [submitError, setSubmitError] = useState<string | null>(null);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setSubmitError(null);

    const nextErrors: { fullName?: string; email?: string; password?: string } = {};
    const cleanName = fullName.trim();
    if (!cleanName) {
      nextErrors.fullName = 'Full name is required.';
    } else if (cleanName.length > BLUEPRINT_LIMITS.MAX_FULL_NAME_LENGTH) {
      nextErrors.fullName = `Full name must be ${BLUEPRINT_LIMITS.MAX_FULL_NAME_LENGTH} characters or fewer.`;
    }

    const emailErr = validateEmail(email);
    if (emailErr) nextErrors.email = emailErr;

    const passwordErr = validatePassword(password, true);
    if (passwordErr) nextErrors.password = passwordErr;

    setFieldErrors(nextErrors);
    if (Object.keys(nextErrors).length > 0) return;

    setSubmitting(true);
    try {
      await register(cleanName, email, password);
    } catch (error) {
      setSubmitError(getReadableAuthError(error));
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="min-h-screen grid lg:grid-cols-2 bg-white">
      {/* Left Architectural Navy Security Panel */}
      <div className="hidden lg:flex flex-col justify-between bg-[#0B162C] text-white p-12">
        <div className="flex items-center gap-3">
          <div className="w-9 h-9 rounded-md bg-blue-600 flex items-center justify-center">
            <Shield className="w-5 h-5 text-white" aria-hidden="true" />
          </div>
          <span className="text-xl font-bold tracking-tight">TrustVault</span>
        </div>

        <div className="max-w-md space-y-6">
          <h1 className="text-4xl font-semibold tracking-tight leading-tight text-white">
            Create your verified security identity.
          </h1>
          <p className="text-base text-slate-300 leading-relaxed">
            Every TrustVault account is provisioned through Firebase Authentication with mandatory email verification before accessing encrypted vault operations.
          </p>
          <div className="pt-6 border-t border-slate-800 space-y-3 text-sm text-slate-300">
            <p>Isolated user profile storage</p>
            <p>Minimum 8-character password with mixed complexity</p>
            <p>Automatic verification email dispatch on registration</p>
          </div>
        </div>

        <p className="text-xs text-slate-400">
          TrustVault Document Security Platform
        </p>
      </div>

      {/* Right Registration Form */}
      <div className="flex items-center justify-center p-6 sm:p-12 bg-slate-50 lg:bg-white">
        <div className="w-full max-w-md bg-white border border-slate-200 lg:border-0 rounded-lg p-6 sm:p-8 lg:p-0">
          <div className="flex items-center gap-2.5 lg:hidden mb-8">
            <div className="w-8 h-8 rounded-md bg-blue-600 flex items-center justify-center">
              <Shield className="w-4 h-4 text-white" aria-hidden="true" />
            </div>
            <span className="text-lg font-bold text-slate-900">TrustVault</span>
          </div>

          <h2 className="text-2xl font-semibold text-slate-900">Create TrustVault account</h2>
          <p className="mt-1.5 text-sm text-slate-600">
            Register with your full name, work email, and a strong password.
          </p>

          {submitError && (
            <div className="mt-6">
              <AlertBanner
                variant="error"
                title="Registration Failed"
                message={submitError}
              />
            </div>
          )}

          <form onSubmit={handleSubmit} noValidate className="mt-6 space-y-5">
            <div>
              <label htmlFor="register-name" className="block text-sm font-medium text-slate-700">
                Full name
              </label>
              <input
                id="register-name"
                type="text"
                autoComplete="name"
                value={fullName}
                onChange={(e) => {
                  setFullName(e.target.value);
                  if (fieldErrors.fullName) setFieldErrors((prev) => ({ ...prev, fullName: undefined }));
                }}
                placeholder="Alex Morgan"
                className={`mt-1.5 block w-full px-3.5 py-2.5 text-sm bg-white border rounded-md text-slate-900 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-600/20 focus:border-blue-600 ${
                  fieldErrors.fullName ? 'border-red-500' : 'border-slate-300'
                }`}
              />
              {fieldErrors.fullName && (
                <p className="mt-1.5 text-xs text-red-600">{fieldErrors.fullName}</p>
              )}
            </div>

            <div>
              <label htmlFor="register-email" className="block text-sm font-medium text-slate-700">
                Email address
              </label>
              <input
                id="register-email"
                type="email"
                autoComplete="email"
                value={email}
                onChange={(e) => {
                  setEmail(e.target.value);
                  if (fieldErrors.email) setFieldErrors((prev) => ({ ...prev, email: undefined }));
                }}
                placeholder="alex@organization.com"
                className={`mt-1.5 block w-full px-3.5 py-2.5 text-sm bg-white border rounded-md text-slate-900 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-600/20 focus:border-blue-600 ${
                  fieldErrors.email ? 'border-red-500' : 'border-slate-300'
                }`}
              />
              {fieldErrors.email && (
                <p className="mt-1.5 text-xs text-red-600">{fieldErrors.email}</p>
              )}
            </div>

            <div>
              <label htmlFor="register-password" className="block text-sm font-medium text-slate-700">
                Password
              </label>
              <div className="mt-1.5 relative">
                <input
                  id="register-password"
                  type={showPassword ? 'text' : 'password'}
                  autoComplete="new-password"
                  value={password}
                  onChange={(e) => {
                    setPassword(e.target.value);
                    if (fieldErrors.password) setFieldErrors((prev) => ({ ...prev, password: undefined }));
                  }}
                  placeholder="Minimum 8 characters"
                  className={`block w-full pl-3.5 pr-10 py-2.5 text-sm bg-white border rounded-md text-slate-900 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-600/20 focus:border-blue-600 ${
                    fieldErrors.password ? 'border-red-500' : 'border-slate-300'
                  }`}
                />
                <button
                  type="button"
                  onClick={() => setShowPassword((prev) => !prev)}
                  aria-label={showPassword ? 'Hide password' : 'Show password'}
                  className="absolute inset-y-0 right-0 px-3 flex items-center text-slate-500 hover:text-slate-800"
                >
                  {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                </button>
              </div>
              {fieldErrors.password ? (
                <p className="mt-1.5 text-xs text-red-600">{fieldErrors.password}</p>
              ) : (
                <p className="mt-1.5 text-xs text-slate-500">
                  Must contain at least 8 characters, including uppercase, lowercase, and a digit.
                </p>
              )}
            </div>

            <button
              type="submit"
              disabled={submitting}
              className="w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 text-sm font-semibold text-white bg-blue-600 hover:bg-blue-700 disabled:opacity-60 rounded-md transition-colors focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-blue-600"
            >
              <UserPlus className="w-4 h-4" aria-hidden="true" />
              <span>{submitting ? 'Creating Account...' : 'Create Account'}</span>
            </button>
          </form>

          <p className="mt-6 text-sm text-slate-600 text-center">
            Already have an account?{' '}
            <button
              type="button"
              onClick={onSwitchToLogin}
              className="font-semibold text-blue-600 hover:text-blue-700"
            >
              Sign in
            </button>
          </p>
        </div>
      </div>
    </div>
  );
}
