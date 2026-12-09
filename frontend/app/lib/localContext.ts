const MAX_LEASE_MS = 5 * 60 * 1000;
const UTC_TIMESTAMP = /^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,6}))?(?:Z|\+00:00)$/;

export type ClientClock = { wall: number; monotonic: number };
export type LocalContextInstallation = { binding: string; expires: ClientClock };

export function readClientClock(): ClientClock {
  return { wall: Date.now(), monotonic: performance.now() };
}

export function browserOffline(): boolean {
  return typeof navigator !== "undefined" && navigator.onLine === false;
}

export function localContextIsCurrent(installation: LocalContextInstallation, now: ClientClock): boolean {
  return now.wall < installation.expires.wall && now.monotonic < installation.expires.monotonic;
}

function readUtcTimestamp(value: unknown): number {
  const match = typeof value === "string" ? UTC_TIMESTAMP.exec(value) : null;
  if (!match) return NaN;
  const fraction = (match[2] ?? "").padEnd(6, "0");
  const iso = `${match[1]}.${fraction.slice(0, 3)}Z`;
  const ms = Date.parse(iso);
  // Date.parse can normalize an invalid calendar date instead of rejecting it.
  return Number.isFinite(ms) && new Date(ms).toISOString() === iso ? ms + Number(fraction.slice(3)) / 1000 : NaN;
}

export function localContextInstallations(value: unknown, started: ClientClock): LocalContextInstallation[] {
  if (browserOffline() || !Array.isArray(value)) return [];
  const now = readClientClock();
  return value.flatMap((entry: unknown) => {
    if (!entry || typeof entry !== "object") return [];
    const { binding, observed_at, expires_at } = entry as Record<string, unknown>;
    if (typeof binding !== "string" || !/^[0-9a-f]{64}$/.test(binding)) return [];
    const ttl = readUtcTimestamp(expires_at) - readUtcTimestamp(observed_at);
    if (!(ttl > 0 && ttl <= MAX_LEASE_MS)) return [];
    // Map's timestamps express remaining time. Anchor to the request start to
    // count network delay without relying on either clock's absolute time.
    const installation = { binding, expires: { wall: started.wall + ttl, monotonic: started.monotonic + ttl } };
    return localContextIsCurrent(installation, now) ? [installation] : [];
  });
}
