import { createContext, useCallback, startTransition, useContext, useEffect, useMemo, useState } from 'react';

import appBackgroundURL from '../assets/app-background.avif';
import { ApiError, apiFetch, apiJSON, messageFromError } from '../lib/api';
import { preloadAnalysisRoute } from '../routes/lazyRoutes';
import type { AuthSession } from '../lib/types';

interface AuthContextValue {
  error: string | null;
  loading: boolean;
  session: AuthSession | null;
  login: (username: string, password: string) => Promise<void>;
  logout: () => Promise<void>;
  refreshSession: (options?: { minDelayMs?: number }) => Promise<void>;
}

const AuthContext = createContext<AuthContextValue | null>(null);

// Short floor so a fast session check does not flash the loader for a
// single frame; consumed once per loading sequence, never stacked.
const MIN_LOADER_DURATION_MS = 300;
// The background is imported from src/assets so Vite hashes it into
// /assets/ and the embedded handler can serve it as immutable.

const minLoaderDelay = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms));

const preloadBackgroundImage = () =>
  new Promise<void>((resolve) => {
    if (typeof window === 'undefined') {
      resolve();
      return;
    }
    const img = new Image();
    img.src = appBackgroundURL;
    img.onload = () => resolve();
    img.onerror = () => resolve();
  });

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const [session, setSession] = useState<AuthSession | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const refreshSession = useCallback(async (options?: { minDelayMs?: number }) => {
    try {
      // Prepare the default landing route's static chunk in parallel with
      // session verification. Static module fetch only — no protected API,
      // never rejects, and not an authorization check of any kind.
      const analysisChunk = preloadAnalysisRoute();
      void preloadBackgroundImage();
      const req = apiFetch<AuthSession>('/v1/auth/session');
      const [nextSession] = await Promise.all([
        req,
        minLoaderDelay(options?.minDelayMs ?? MIN_LOADER_DURATION_MS),
      ]);
      if (!nextSession || typeof nextSession !== 'object' || Array.isArray(nextSession)) {
        throw new Error(
          'The Safe Zone API returned an invalid session response. Check the API origin and restart the UI after changing it.',
        );
      }
      // Keep the single continuous loader until the landing module is
      // ready to paint (authenticated landings only), so the overlay
      // never hides and re-shows.
      if (nextSession) {
        await analysisChunk;
      }
      startTransition(() => {
        setSession(nextSession);
        setError(null);
        setLoading(false);
      });
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        startTransition(() => {
          setSession(null);
          setError(null);
          setLoading(false);
        });
        return;
      }

      startTransition(() => {
        setSession(null);
        setError(messageFromError(err));
        setLoading(false);
      });
    }
  }, []);

  useEffect(() => {
    void refreshSession();
  }, [refreshSession]);

  const login = useCallback(
    async (username: string, password: string) => {
      setError(null);
      setLoading(true);

      try {
        // Preload the Analysis chunk and app background image alongside the auth request
        // and the single intentional minimum loader duration — one wait, one loader chain.
        const analysisChunk = preloadAnalysisRoute();
        void preloadBackgroundImage();
        const req = apiJSON<AuthSession & { status: string }>(
          '/v1/auth/login',
          { username, password },
          { method: 'POST' },
        );
        const [loginResp] = await Promise.all([req, minLoaderDelay(MIN_LOADER_DURATION_MS), analysisChunk]);
        if (loginResp && typeof loginResp.username === 'string' && loginResp.username) {
          startTransition(() => {
            setSession(loginResp);
            setError(null);
            setLoading(false);
          });
          return;
        }
        // Older API without a session payload: verify via the session endpoint.
        await refreshSession({ minDelayMs: 0 });
      } catch (err) {
        startTransition(() => {
          setSession(null);
          setError(messageFromError(err));
          setLoading(false);
        });
        throw err;
      }
    },
    [refreshSession],
  );

  const logout = useCallback(async () => {
    try {
      await apiFetch<{ status: string }>('/v1/auth/logout', { method: 'POST' });
    } catch (err) {
      setError(messageFromError(err));
    } finally {
      startTransition(() => {
        setSession(null);
      });
    }
  }, []);

  const value = useMemo<AuthContextValue>(
    () => ({
      error,
      loading,
      session,
      login,
      logout,
      refreshSession,
    }),
    [error, loading, login, logout, refreshSession, session],
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth() {
  const value = useContext(AuthContext);
  if (!value) {
    throw new Error('useAuth must be used within AuthProvider');
  }
  return value;
}

// useCanMutate reports whether the signed-in operator may change state.
//
// The API enforces this on the server, but a control that is enabled and
// then answers 403 is a worse experience than a control that is disabled
// with a reason. The session already carries the flag, so this is a lookup.
export function useCanMutate(): boolean {
  const { session } = useAuth();
  return session?.can_mutate === true;
}

// READ_ONLY_HINT explains why a mutation control is disabled, in the same
// words the operator sees in the guest notice.
export const READ_ONLY_HINT = 'Your session is read-only. Ask an administrator for access.';
