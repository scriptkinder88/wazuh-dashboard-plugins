/*
 * Agents and groups read in full through the Wazuh server API, for the
 * selectors of the management tabs.
 */
import { WzRequest } from '../shims/wz-request';

/** Largest page the Wazuh server API returns (its maximum `limit`). */
export const API_MAX_LIMIT = 100000;

interface ApiItems<T> {
  data?: { data?: { affected_items?: T[] } };
}

const items = <T>(response: unknown): T[] =>
  (response as ApiItems<T>)?.data?.data?.affected_items || [];

/** Every agent but the manager, with the fields in `select`. */
export const fetchAllAgents = async <T>(select: string[]): Promise<T[]> =>
  items<T>(
    await WzRequest.apiReq('GET', '/agents', {
      params: { select: select.join(','), q: 'id!=000', limit: API_MAX_LIMIT },
    }),
  );

/** Every group, with all its fields. */
export const fetchAllGroups = async <T>(): Promise<T[]> =>
  items<T>(
    await WzRequest.apiReq('GET', '/groups', {
      params: { limit: API_MAX_LIMIT },
    }),
  );

const sortedNames = (list: Array<{ name?: string }>) =>
  list
    .map(item => item.name || '')
    .filter(Boolean)
    .sort();

export const fetchAgentNames = async (): Promise<string[]> =>
  sortedNames(await fetchAllAgents<{ name?: string }>(['name']));

export const fetchGroupNames = async (): Promise<string[]> =>
  sortedNames(await fetchAllGroups<{ name?: string }>());

export interface GroupAgent {
  id: string;
  name: string;
  status?: string;
  os?: { name?: string; platform?: string };
}

/** The agents that belong to a group now, sorted by name. */
export const fetchGroupAgents = async (group: string): Promise<GroupAgent[]> =>
  items<GroupAgent>(
    await WzRequest.apiReq('GET', `/groups/${encodeURIComponent(group)}/agents`, {
      params: { select: 'id,name,status,os.name,os.platform', limit: API_MAX_LIMIT },
    }),
  ).sort((a, b) => String(a.name || a.id).localeCompare(String(b.name || b.id)));
