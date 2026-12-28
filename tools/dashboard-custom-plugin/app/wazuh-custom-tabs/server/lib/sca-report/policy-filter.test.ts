import { filterSourcePolicies, policyMatcher } from './policy-filter';
import type { ScaSource } from './sca-types';

const summary = (policyKey: string, policy: string) => ({
  agentId: '001',
  policyKey,
  policy,
  totalChecks: 1,
  passed: 1,
  failed: 0,
  invalid: 0,
  score: 100,
});

const source: ScaSource = {
  label: 'test',
  getAgentInventory: async () => new Map(),
  getLatestPolicySummaries: async () =>
    new Map([
      ['001::ciscat_rhel7', summary('ciscat_rhel7', 'CIS-CAT Red Hat 7')],
      ['001::cis_rhel7', summary('cis_rhel7', 'CIS Red Hat 7')],
      ['001::custom', summary('custom', 'Company baseline')],
    ]),
  forEachLatestCheck: async (_ids, onCheck) => {
    await onCheck({ key: { policy: 'ciscat_rhel7' }, source: {} as any });
    await onCheck({ key: { policy: 'cis_rhel7' }, source: {} as any });
    await onCheck({ key: { policy: 'custom' }, source: {} as any });
  },
};

describe('policyMatcher', () => {
  it('uses the published ids when there are some', () => {
    const keep = policyMatcher(['custom']);
    expect(keep(['custom'])).toBe(true);
    expect(keep(['cis_rhel7', 'CIS Red Hat 7'])).toBe(false);
    expect(keep(['CIS-CAT name', 'custom'])).toBe(true);
  });
  it('falls back to the policies named CIS when no id is known', () => {
    const keep = policyMatcher([]);
    expect(keep(['ciscat_rhel7'])).toBe(true);
    expect(keep(['x', 'CIS-CAT Ubuntu'])).toBe(true);
    expect(keep(['cis_rhel7', 'CIS Red Hat 7'])).toBe(false);
    expect(keep(['custom', 'Company baseline'])).toBe(false);
  });
});

describe('filterSourcePolicies', () => {
  it('keeps only the wanted policies in summaries and checks', async () => {
    const filtered = filterSourcePolicies(source, policyMatcher(['ciscat_rhel7']));
    const summaries = await filtered.getLatestPolicySummaries(['001']);
    expect([...summaries.keys()]).toEqual(['001::ciscat_rhel7']);
    const seen: string[] = [];
    await filtered.forEachLatestCheck(['001'], e => {
      seen.push(String(e.key.policy));
    });
    expect(seen).toEqual(['ciscat_rhel7']);
  });
});
