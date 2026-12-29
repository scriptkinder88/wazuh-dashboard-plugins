/*
 * Keeps only some policies of an SCA source: the CIS-CAT report is the SCA report restricted to the
 * policies the CIS-CAT bridge feeds into SCA. The policies are the ids the bridge publishes (Wazuh 4.x)
 * or, when none are known (Wazuh 5.x has no lists), the ones whose id or name says CIS-CAT or TAILORED:
 * the bridge names its policies "<benchmark> - TAILORED <profile> (os-<key>)" with ids "..._tailored_...",
 * while the stock cis_* policies of Wazuh are plain SCA and stay out.
 *
 * A source may key policies by id or by name, and the check events of a Wazuh 4.x alert carry only the policy
 * NAME (no id): the name is turned into the id through the policy summaries, which carry both.
 */
import type { ScaSource } from './sca-types';

const BRIDGE_NAME = /cis[-_ ]?cat|tailored/i;

type Names = Array<string | undefined | null>;

export const policyMatcher = (policyIds: string[] | undefined) => {
  const ids = new Set((policyIds || []).map(String));
  return (names: Names) => {
    const known = names.filter(Boolean).map(String);
    return ids.size ? known.some(n => ids.has(n)) : known.some(n => BRIDGE_NAME.test(n));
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
  forEachLatestCheck: async (agentIds, onCheck) => {
    // name -> id, from the summaries of the same agents (a check event may know only the name)
    const idByName = new Map<string, string>();
    for (const s of (await source.getLatestPolicySummaries(agentIds)).values()) {
      if (s.policyId) {
        idByName.set(String(s.policy), String(s.policyId));
        idByName.set(String(s.policyKey), String(s.policyId));
      }
    }
    return source.forEachLatestCheck(agentIds, entry => {
      const doc: any = entry.source;
      const name = doc?.data?.sca?.policy ?? doc?.policy?.name;
      const names: Names = [
        entry.key?.policy == null ? undefined : String(entry.key.policy),
        doc?.data?.sca?.policy_id,
        doc?.data?.sca?.policy,
        doc?.policy?.id,
        doc?.policy?.name,
        idByName.get(String(name)),
        idByName.get(String(entry.key?.policy)),
      ];
      return keep(names) ? onCheck(entry) : undefined;
    });
  },
});
