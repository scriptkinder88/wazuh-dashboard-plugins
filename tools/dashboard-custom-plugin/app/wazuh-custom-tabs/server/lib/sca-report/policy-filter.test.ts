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

describe('check events that carry only the policy name (Wazuh 4.x alerts)', () => {
  const byName: ScaSource = {
    label: 'alerts',
    getAgentInventory: async () => new Map(),
    getLatestPolicySummaries: async () =>
      new Map([
        ['001::NAME-A', { ...summary('NAME-A', 'NAME-A'), policyId: 'bridge_policy' }],
        ['001::NAME-B', { ...summary('NAME-B', 'NAME-B'), policyId: 'stock_policy' }],
      ]),
    forEachLatestCheck: async (_ids, onCheck) => {
      await onCheck({ key: { policy: 'NAME-A' }, source: { data: { sca: { policy: 'NAME-A' } } } as any });
      await onCheck({ key: { policy: 'NAME-B' }, source: { data: { sca: { policy: 'NAME-B' } } } as any });
    },
  };
  it('keeps the checks whose policy name maps to a wanted id through the summaries', async () => {
    const seen: string[] = [];
    await filterSourcePolicies(byName, policyMatcher(['bridge_policy'])).forEachLatestCheck(['001'], e => {
      seen.push(String(e.key.policy));
    });
    expect(seen).toEqual(['NAME-A']);
  });
  it('recognises the bridge policies by their TAILORED name when no id is known', () => {
    const keep = policyMatcher([]);
    expect(keep(['CIS Red Hat Enterprise Linux 9 v2.0.0 - TAILORED Level_1 Server (os-rhel9_v2_0_0)'])).toBe(true);
    expect(keep(['cis_rhel9_v2_0_0_tailored_l1_server'])).toBe(true);
    expect(keep(['cis_rhel9', 'CIS RHEL 9'])).toBe(false);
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
