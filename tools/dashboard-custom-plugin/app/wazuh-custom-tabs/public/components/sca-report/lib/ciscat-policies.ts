import { CISCAT_LISTS } from '../../../../common/ciscat/store';
import { existingLists, readList } from '../../ciscat/lib/lists-api';

/**
 * Ids of the SCA policies the CIS-CAT bridge publishes, from the master's OS list. Empty when the
 * lists cannot be read (no lists API on Wazuh 5.x, or no permission): the server then falls back to
 * the policies whose name says CIS.
 */
export const readCiscatPolicyIds = async (): Promise<string[]> => {
  try {
    const existing = await existingLists();
    const list = await readList(CISCAT_LISTS.oskeys, existing);
    return Object.values(list.records)
      .map((entry: any) => String(entry?.policy_id || ''))
      .filter(Boolean);
  } catch {
    return [];
  }
};
