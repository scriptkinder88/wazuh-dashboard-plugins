/** Result and compliance shapes of the two places SCA data lives. */

export type ScaResult = 'passed' | 'failed' | 'not_applicable';

/** "Passed", "failed", "Not applicable", "not applicable" and the API's "" all land here. */
export const normalizeResult = (value: unknown): ScaResult => {
  const text = String(value ?? '').toLowerCase().replace(/[\s_-]+/g, ' ').trim();
  if (text === 'passed' || text === 'pass') return 'passed';
  if (text === 'failed' || text === 'fail') return 'failed';
  return 'not_applicable';
};

/**
 * The indexer keeps compliance as a list of "key:value" strings; the API as a list of
 * { key, value }. Only the first colon splits, so a value may contain colons.
 */
export const normalizeCompliance = (raw: unknown): Array<{ key: string; value: string }> => {
  if (!Array.isArray(raw)) return [];
  const out: Array<{ key: string; value: string }> = [];
  for (const entry of raw) {
    if (typeof entry === 'string') {
      const at = entry.indexOf(':');
      if (at > 0) out.push({ key: entry.slice(0, at).trim(), value: entry.slice(at + 1).trim() });
    } else if (entry && typeof entry === 'object' && 'key' in entry) {
      out.push({ key: String((entry as any).key), value: String((entry as any).value ?? '') });
    }
  }
  return out;
};
