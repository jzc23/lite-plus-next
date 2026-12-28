import { describe, expect, it } from 'vitest';
import { compareSemver, isAgentOutdated } from './version';

describe('version comparison helpers', () => {
  it('compares semver strings numerically including multi-digit segments', () => {
    expect(compareSemver('v3.3.2', 'v3.3.10')).toBe(-1);
    expect(compareSemver('v3.3.10', '3.3.2')).toBe(1);
    expect(compareSemver('v3.4.0', '3.4.0')).toBe(0);
    expect(compareSemver('v3.4.0-rc1', 'v3.4.0')).toBe(-1);
    expect(compareSemver('v3.4.0', 'v3.4.0-rc1')).toBe(1);
  });

  it('detects outdated agent versions accurately', () => {
    expect(isAgentOutdated('v3.3.2', 'v3.4.0')).toBe(true);
    expect(isAgentOutdated('v3.4.0', 'v3.4.0')).toBe(false);
    expect(isAgentOutdated('v3.4.1', 'v3.4.0')).toBe(false);
    expect(isAgentOutdated('dev', 'v3.4.0')).toBe(true);
    expect(isAgentOutdated('', 'v3.4.0')).toBe(true);
    expect(isAgentOutdated('v3.3.2', '')).toBe(false);
    expect(isAgentOutdated('v3.3.2', undefined)).toBe(false);
  });
});
