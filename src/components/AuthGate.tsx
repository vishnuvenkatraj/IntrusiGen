import React, { useState } from 'react';
import {
  Shield,
  TriangleAlert as AlertTriangle,
  Lock,
  User as UserIcon,
  UserPlus,
  LogIn,
  Eye,
  EyeOff,
  Activity,
  Cpu,
  Zap
} from 'lucide-react';
import { loginAccount, registerAccount } from '../services/geminiService';

export interface AuthUser {
  uid: string;
  username: string;
}

interface AuthGateProps {
  onAuthenticated: (user: AuthUser) => void;
}

export const AuthGate: React.FC<AuthGateProps> = ({ onAuthenticated }) => {
  const [mode, setMode] = useState<'login' | 'register'>('login');
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [isSubmitting, setIsSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const switchMode = (nextMode: 'login' | 'register') => {
    setMode(nextMode);
    setError(null);
    setConfirmPassword('');
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);

    const trimmedUsername = username.trim();
    if (!trimmedUsername) {
      setError('Please enter your username.');
      return;
    }

    if (mode === 'register') {
      if (
        trimmedUsername.length < 3 ||
        trimmedUsername.length > 32 ||
        !/^[a-zA-Z0-9_.-]+$/.test(trimmedUsername)
      ) {
        setError(
          "Username must be 3-32 characters and use only letters, numbers, '.', '-', or '_'."
        );
        return;
      }
      if (password.length < 6) {
        setError('Password must be at least 6 characters.');
        return;
      }
      if (password !== confirmPassword) {
        setError('Passwords do not match.');
        return;
      }
    } else if (!password) {
      setError('Please enter your password.');
      return;
    }

    setIsSubmitting(true);
    try {
      const result =
        mode === 'register'
          ? await registerAccount(trimmedUsername, password)
          : await loginAccount(trimmedUsername, password);
      onAuthenticated(result.user);
    } catch (err: unknown) {
      setError(
        err instanceof Error ? err.message : 'Unable to authenticate. Please try again.'
      );
    } finally {
      setIsSubmitting(false);
    }
  };

  return (
    <div className="min-h-screen bg-zinc-950 text-zinc-100 flex items-center justify-center p-6">
      <div className="max-w-lg w-full bg-zinc-900/70 border border-zinc-800 rounded-3xl p-8 md:p-10 space-y-7 shadow-2xl">
        <div className="flex items-center gap-3">
          <div className="p-3 bg-emerald-500 rounded-2xl">
            <Shield size={28} className="text-zinc-950" />
          </div>
          <div>
            <h1 className="text-2xl font-bold tracking-tight">IntrusiGen</h1>
            <p className="text-xs text-zinc-400">AI-Powered Intrusion Detection Workspace</p>
          </div>
        </div>

        <div className="space-y-2">
          <h2 className="text-2xl md:text-3xl font-bold tracking-tight text-zinc-100">
            {mode === 'login' ? 'Sign in to your console' : 'Create your analyst account'}
          </h2>
          <p className="text-sm text-zinc-400 leading-relaxed">
            {mode === 'login'
              ? 'Enter your username and password to access your datasets, GAN + XGBoost models, and incident queue.'
              : 'Register a new username and password to initialize a private security console.'}
          </p>
        </div>

        {/* Mode Switcher: Existing User vs New User */}
        <div className="grid grid-cols-2 gap-2 p-1.5 bg-zinc-950 border border-zinc-800 rounded-2xl">
          <button
            type="button"
            onClick={() => switchMode('login')}
            className={`py-2.5 px-4 rounded-xl text-sm font-semibold transition-all flex items-center justify-center gap-2 ${
              mode === 'login'
                ? 'bg-emerald-500 text-zinc-950 shadow-sm'
                : 'text-zinc-400 hover:text-zinc-200'
            }`}
          >
            <LogIn size={16} />
            Existing User
          </button>
          <button
            type="button"
            onClick={() => switchMode('register')}
            className={`py-2.5 px-4 rounded-xl text-sm font-semibold transition-all flex items-center justify-center gap-2 ${
              mode === 'register'
                ? 'bg-emerald-500 text-zinc-950 shadow-sm'
                : 'text-zinc-400 hover:text-zinc-200'
            }`}
          >
            <UserPlus size={16} />
            New User
          </button>
        </div>

        {error && (
          <div
            role="alert"
            className="p-4 rounded-2xl bg-red-500/10 border border-red-500/20 text-red-300 text-sm flex items-start gap-3"
          >
            <AlertTriangle size={18} className="shrink-0 mt-0.5 text-red-400" />
            <span>{error}</span>
          </div>
        )}

        <form onSubmit={handleSubmit} className="space-y-4">
          <div className="space-y-1.5">
            <label
              htmlFor="auth-username"
              className="block text-xs font-semibold uppercase tracking-wider text-zinc-400"
            >
              Username
            </label>
            <div className="relative">
              <UserIcon
                size={17}
                className="absolute left-3.5 top-1/2 -translate-y-1/2 text-zinc-500"
              />
              <input
                id="auth-username"
                type="text"
                autoComplete="username"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                placeholder="e.g. sec_analyst"
                className="w-full bg-zinc-950 border border-zinc-800 rounded-xl py-3 pl-11 pr-4 text-sm text-zinc-100 placeholder:text-zinc-600 focus:outline-none focus:border-emerald-500/70 transition-colors"
                disabled={isSubmitting}
              />
            </div>
          </div>

          <div className="space-y-1.5">
            <label
              htmlFor="auth-password"
              className="block text-xs font-semibold uppercase tracking-wider text-zinc-400"
            >
              Password
            </label>
            <div className="relative">
              <Lock
                size={17}
                className="absolute left-3.5 top-1/2 -translate-y-1/2 text-zinc-500"
              />
              <input
                id="auth-password"
                type={showPassword ? 'text' : 'password'}
                autoComplete={mode === 'login' ? 'current-password' : 'new-password'}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder={mode === 'register' ? 'At least 6 characters' : 'Enter your password'}
                className="w-full bg-zinc-950 border border-zinc-800 rounded-xl py-3 pl-11 pr-11 text-sm text-zinc-100 placeholder:text-zinc-600 focus:outline-none focus:border-emerald-500/70 transition-colors"
                disabled={isSubmitting}
              />
              <button
                type="button"
                onClick={() => setShowPassword((prev) => !prev)}
                className="absolute right-3 top-1/2 -translate-y-1/2 text-zinc-500 hover:text-zinc-300 p-1"
                aria-label={showPassword ? 'Hide password' : 'Show password'}
              >
                {showPassword ? <EyeOff size={16} /> : <Eye size={16} />}
              </button>
            </div>
          </div>

          {mode === 'register' && (
            <div className="space-y-1.5">
              <label
                htmlFor="auth-confirm-password"
                className="block text-xs font-semibold uppercase tracking-wider text-zinc-400"
              >
                Confirm Password
              </label>
              <div className="relative">
                <Lock
                  size={17}
                  className="absolute left-3.5 top-1/2 -translate-y-1/2 text-zinc-500"
                />
                <input
                  id="auth-confirm-password"
                  type={showPassword ? 'text' : 'password'}
                  autoComplete="new-password"
                  value={confirmPassword}
                  onChange={(e) => setConfirmPassword(e.target.value)}
                  placeholder="Re-enter your password"
                  className="w-full bg-zinc-950 border border-zinc-800 rounded-xl py-3 pl-11 pr-4 text-sm text-zinc-100 placeholder:text-zinc-600 focus:outline-none focus:border-emerald-500/70 transition-colors"
                  disabled={isSubmitting}
                />
              </div>
            </div>
          )}

          <button
            type="submit"
            disabled={isSubmitting}
            className="w-full bg-emerald-500 hover:bg-emerald-600 disabled:opacity-50 text-zinc-950 font-bold py-3.5 px-6 rounded-2xl transition-colors flex items-center justify-center gap-2.5 mt-2"
          >
            {mode === 'login' ? <LogIn size={18} /> : <UserPlus size={18} />}
            {isSubmitting
              ? mode === 'login'
                ? 'Signing in...'
                : 'Creating account...'
              : mode === 'login'
                ? 'Sign In'
                : 'Create Account & Sign In'}
          </button>
        </form>

        <div className="grid grid-cols-3 gap-3 text-xs pt-2 border-t border-zinc-800/80">
          <div className="bg-zinc-950/70 border border-zinc-800 rounded-2xl p-3 space-y-1">
            <Activity size={15} className="text-emerald-400" />
            <div className="font-semibold text-zinc-200">Threat Analytics</div>
            <div className="text-zinc-500">CSV insights</div>
          </div>
          <div className="bg-zinc-950/70 border border-zinc-800 rounded-2xl p-3 space-y-1">
            <Cpu size={15} className="text-emerald-400" />
            <div className="font-semibold text-zinc-200">GAN + XGBoost</div>
            <div className="text-zinc-500">Model training</div>
          </div>
          <div className="bg-zinc-950/70 border border-zinc-800 rounded-2xl p-3 space-y-1">
            <Zap size={15} className="text-emerald-400" />
            <div className="font-semibold text-zinc-200">Live Detection</div>
            <div className="text-zinc-500">Alerts &amp; IP rules</div>
          </div>
        </div>
      </div>
    </div>
  );
};
