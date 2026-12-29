/*
 * Which kind of SCA policy it is. The CIS-CAT Pro bridge names its policies
 * "<benchmark> - TAILORED <profile> (os-<key>)" with ids "..._tailored_..."; every other policy is one the
 * Wazuh agent ships and runs by itself. Same rule as the report filter (server/lib/sca-report/policy-filter.ts).
 */
export type PolicyFamily = 'ciscat' | 'standard';

const BRIDGE_NAME = /cis[-_ ]?cat|tailored/i;

export const policyFamily = (policy: { id?: string; name?: string }): PolicyFamily =>
  BRIDGE_NAME.test(`${policy.id || ''} ${policy.name || ''}`) ? 'ciscat' : 'standard';

export const FAMILY_LABEL: Record<PolicyFamily, string> = {
  ciscat: 'CIS-CAT Pro',
  standard: 'Wazuh SCA standard',
};

/** "[CIS-CAT Pro] name" or "[Wazuh SCA standard] name". */
export const labelPolicy = (policy: { id?: string; name?: string }): string =>
  `[${FAMILY_LABEL[policyFamily(policy)]}] ${policy.name || policy.id || 'SCA policy'}`;
