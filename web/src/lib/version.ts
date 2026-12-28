/**
 * Semver comparison helpers for Panel / Agent release update detection.
 */

export function normalizeVersion(raw?: string | null): string {
  return (raw ?? '').trim().toLowerCase().replace(/^v/, '');
}

function parseSemver(raw?: string | null): { core: [number, number, number]; pre: string } | null {
  let norm = normalizeVersion(raw);
  if (!norm) return null;
  const plusIdx = norm.indexOf('+');
  if (plusIdx >= 0) {
    norm = norm.slice(0, plusIdx);
  }
  let pre = '';
  const dashIdx = norm.indexOf('-');
  if (dashIdx >= 0) {
    pre = norm.slice(dashIdx + 1);
    norm = norm.slice(0, dashIdx);
  }
  const parts = norm.split('.');
  if (parts.length < 2 || parts.length > 3) return null;
  const nums: [number, number, number] = [0, 0, 0];
  for (let i = 0; i < parts.length; i++) {
    const part = parts[i];
    if (part === undefined || !/^\d+$/.test(part)) return null;
    nums[i] = Number(part);
  }
  return { core: nums, pre };
}

/**
 * Compares two version strings.
 * Returns -1 if a < b, 0 if equal, 1 if a > b, or null if non-semver and unequal.
 */
export function compareSemver(a?: string | null, b?: string | null): -1 | 0 | 1 | null {
  const normA = normalizeVersion(a);
  const normB = normalizeVersion(b);
  if (normA === normB) return 0;
  const pa = parseSemver(normA);
  const pb = parseSemver(normB);
  if (!pa || !pb) return null;
  for (let i = 0; i < 3; i++) {
    const va = pa.core[i] ?? 0;
    const vb = pb.core[i] ?? 0;
    if (va !== vb) {
      return va < vb ? -1 : 1;
    }
  }
  if (pa.pre && !pb.pre) return -1;
  if (!pa.pre && pb.pre) return 1;
  if (pa.pre === pb.pre) return 0;
  return pa.pre < pb.pre ? -1 : 1;
}

/**
 * Reports whether a running agent version is older than the target latest release version.
 */
export function isAgentOutdated(agentVersion?: string | null, latestVersion?: string | null): boolean {
  const latest = normalizeVersion(latestVersion);
  if (!latest) return false;
  const current = normalizeVersion(agentVersion);
  if (!current || current === 'dev') return true;
  const cmp = compareSemver(current, latest);
  if (cmp !== null) return cmp < 0;
  return current !== latest;
}
