/*
 * Keeps only some policies of an SCA source: the CIS-CAT report is the SCA report restricted to the
 * policies the CIS-CAT bridge feeds into SCA. The policies are the ids the bridge publishes (Wazuh 4.x)
 * or, when none are known (Wazuh 5.x has no lists), the ones whose id or name says CIS-CAT (the stock
 * cis_* policies of Wazuh are plain SCA and stay out). A source may key policies by id or by name, so
 * every name a policy is known by is compared.
 */
import type { ScaSource } from './sca-types';

const CIS_CAT_NAME = /cis[-_ ]?cat/i;

type Names = Array<string | undefined | null>;

export const policyMatcher = (policyIds: string[] | undefined) => {
  const ids = new Set((policyIds || []).map(String));
  return (names: Names) => {
    const known = names.filter(Boolean).map(String);
    return ids.size ? known.some(n => ids.has(n)) : known.some(n => CIS_CAT_NAME.test(n));
  };
};

export const filterSourcePolicies = (
  source: ScaSource,
  keep: (names: Names) => boolean,
): ScaSource => ({
  ...source,
  getLatestPolicySummaries: async agentIds => {
    const all = await source.getLatestPolicySummaries(agentIds);
    return new Map([...all].filter(([, s]) => keep([s.policyId, s.policyKey, s.policy])));
  },
  forEachLatestCheck: (agentIds, onCheck) =>
    source.forEachLatestCheck(agentIds, entry => {
      const doc: any = entry.source;
      const names: Names = [
        entry.key?.policy == null ? undefined : String(entry.key.policy),
        doc?.data?.sca?.policy_id,
        doc?.data?.sca?.policy,
        doc?.policy?.id,
        doc?.policy?.name,
      ];
      return keep(names) ? onCheck(entry) : undefined;
    }),
});
