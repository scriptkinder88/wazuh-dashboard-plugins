/*
 * Group changes through the Wazuh server API: create a group, add agents to it or remove them. The
 * agents go in pages (the API takes a list in the URL), and the answers of the pages are merged
 * into one, with the agents that failed grouped by error.
 */
import { WzRequest } from '../../../shims/wz-request';

export type ErrorAgent = {
  error: { code?: number; message: string; remediation?: string };
  id: string[];
};

export interface GroupChangeResult {
  affected: string[];
  failed: ErrorAgent[];
  totalFailed: number;
  /** The API's own flag: non-zero when it reports an error. */
  error: number;
  message: string;
}

/** Agent ids per request: the API reads them from the URL, which has a limit. */
export const AGENTS_PER_REQUEST = 1000;

export const createGroup = (groupId: string) =>
  WzRequest.apiReq('POST', '/groups', {
    group_id: groupId, // eslint-disable-line camelcase
  });

/** Failed items of two pages: the same error code lists its agents together. */
export const mergeFailed = (all: ErrorAgent[], page: ErrorAgent[]): ErrorAgent[] => {
  const merged = all.map(item => {
    const same = page.find(p => p.error.code === item.error.code);
    return same ? { ...item, id: [...item.id, ...same.id] } : item;
  });
  const fresh = page.filter(p => !all.some(item => item.error.code === p.error.code));
  return [...merged, ...fresh];
};

export const changeGroupMembership = async (parameters: {
  method: 'PUT' | 'DELETE';
  agentIds: string[];
  groupId: string;
  pageSize?: number;
}): Promise<GroupChangeResult> => {
  const { method, agentIds, groupId, pageSize = AGENTS_PER_REQUEST } = parameters;
  const result: GroupChangeResult = { affected: [], failed: [], totalFailed: 0, error: 0, message: '' };
  for (let offset = 0; offset < agentIds.length; offset += pageSize) {
    const response = await WzRequest.apiReq(
      method,
      '/agents/group',
      {
        params: {
          group_id: groupId, // eslint-disable-line camelcase
          agents_list: agentIds.slice(offset, offset + pageSize).join(','), // eslint-disable-line camelcase
          wait_for_complete: true, // eslint-disable-line camelcase
        },
      },
      { returnOriginalResponse: true },
    );
    const body = response?.data || {};
    const data = body.data || {};
    result.affected.push(...(data.affected_items || []));
    result.failed = mergeFailed(result.failed, data.failed_items || []);
    result.totalFailed += data.total_failed_items || 0;
    result.error += body.error || 0;
    const message = body.message || '';
    if (message && !result.message.includes(message)) {
      result.message = result.message ? `${result.message}, ${message}` : message;
    }
  }
  return result;
};

export const addAgentsToGroup = (agentIds: string[], groupId: string) =>
  changeGroupMembership({ method: 'PUT', agentIds, groupId });

export const removeAgentsFromGroup = (agentIds: string[], groupId: string) =>
  changeGroupMembership({ method: 'DELETE', agentIds, groupId });

/** The message of an error, with the hint the stock page gives for a permission problem. */
export const groupErrorMessage = (error: any): string => {
  const message = error?.response?.data?.message || error?.message || 'Unknown error';
  return /permission denied/i.test(message)
    ? `No permissions to modify groups for one or more selected agents. ${message}`
    : message;
};
