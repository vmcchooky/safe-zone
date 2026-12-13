export class ApiError extends Error {
  status: number;
  payload: unknown;

  constructor(message: string, status: number, payload: unknown) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.payload = payload;
  }
}

const DEFAULT_REQUEST_TIMEOUT_MS = 60000;
const MAX_ETAG_ENTRIES = 100;

interface ETagEntry {
  etag: string;
  text: string;
  // The parsed payload is kept alongside the raw text so a 304 can return
  // the identical reference: SWR consumers (and identity-based memos like
  // useStableValue) then see a truly unchanged value on unchanged polls
  // instead of a fresh parse every cycle.
  payload: unknown;
}

const etagCache = new Map<string, ETagEntry>();

function requestCacheKey(input: RequestInfo | URL): string | null {
  if (typeof input === 'string') return input;
  if (input instanceof URL) return input.href;
  return null;
}

function parsePayloadText(text: string, contentType: string): unknown {
  if (contentType.includes('application/json')) {
    return text ? (JSON.parse(text) as unknown) : null;
  }
  return text || null;
}

function storeEtag(key: string, etag: string, text: string, payload: unknown) {
  etagCache.delete(key);
  etagCache.set(key, { etag, text, payload });
  while (etagCache.size > MAX_ETAG_ENTRIES) {
    const oldest = etagCache.keys().next().value;
    if (oldest === undefined) break;
    etagCache.delete(oldest);
  }
}

function extractMessage(payload: unknown, fallback: string): string {
  if (payload && typeof payload === 'object') {
    const record = payload as Record<string, unknown>;
    if (typeof record.error === 'string' && record.error.trim()) {
      return record.error;
    }
    if (typeof record.message === 'string' && record.message.trim()) {
      return record.message;
    }
  }
  if (typeof payload === 'string' && payload.trim()) {
    const text = payload.trim();
    // Non-JSON error bodies are proxy/gateway error pages, not operator
    // messages. Show a bounded head instead of pasting a whole HTML page
    // into toasts and alerts (React still escapes it; this is about noise,
    // not XSS).
    if (text.length > 200) {
      return `${fallback} (response body omitted, ${text.length} chars)`;
    }
    return text;
  }
  return fallback;
}

export async function apiFetch<T>(input: RequestInfo | URL, init: RequestInit = {}): Promise<T> {
  const method = (init.method ?? 'GET').toUpperCase();
  const cacheKey = method === 'GET' ? requestCacheKey(input) : null;
  const headers = new Headers(init.headers || {});
  const cached = cacheKey ? etagCache.get(cacheKey) : undefined;
  if (cached && !headers.has('If-None-Match')) {
    headers.set('If-None-Match', cached.etag);
  }
  const timeoutSignal = AbortSignal.timeout(DEFAULT_REQUEST_TIMEOUT_MS);
  const signal = init.signal ? AbortSignal.any([init.signal, timeoutSignal]) : timeoutSignal;

  const response = await fetch(input, {
    credentials: 'same-origin',
    ...init,
    headers,
    signal,
  });

  if (response.status === 304 && cached) {
    return cached.payload as T;
  }

  const text = await response.text();
  const payload = parsePayloadText(text, response.headers.get('content-type') || '');

  if (!response.ok) {
    throw new ApiError(
      extractMessage(payload, `Request failed with status ${response.status}`),
      response.status,
      payload,
    );
  }

  if (cacheKey && response.ok) {
    const etag = response.headers.get('etag');
    if (etag) {
      storeEtag(cacheKey, etag, text, payload);
    }
  }

  return payload as T;
}

export async function apiJSON<T>(
  input: RequestInfo | URL,
  body: unknown,
  init: RequestInit = {},
): Promise<T> {
  const headers = new Headers(init.headers || {});
  if (!headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }

  return apiFetch<T>(input, {
    ...init,
    headers,
    body: JSON.stringify(body),
  });
}

export function messageFromError(error: unknown): string {
  if (error instanceof ApiError) {
    return error.message;
  }
  if (error instanceof Error) {
    return error.message;
  }
  return 'Unexpected request error';
}
