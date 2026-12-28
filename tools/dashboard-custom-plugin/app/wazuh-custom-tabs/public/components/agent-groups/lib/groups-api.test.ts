import {
  addAgentsToGroup,
  changeGroupMembership,
  createGroup,
  groupErrorMessage,
  mergeFailed,
  removeAgentsFromGroup,
} from './groups-api';
import { WzRequest } from '../../../shims/wz-request';

jest.mock('../../../shims/wz-request', () => ({ WzRequest: { apiReq: jest.fn() } }));

const reply = (affected: string[], failed: any[] = [], extra: any = {}) => ({
  data: {
    data: { affected_items: affected, failed_items: failed, total_failed_items: failed.reduce((n, f) => n + f.id.length, 0) },
    error: 0,
    message: 'ok',
    ...extra,
  },
});

describe('group changes', () => {
  beforeEach(() => jest.resetAllMocks());

  it('creates a group with the id the API expects', async () => {
    (WzRequest.apiReq as jest.Mock).mockResolvedValue({ data: { error: 0 } });
    await createGroup('web-prod');
    expect(WzRequest.apiReq).toHaveBeenCalledWith('POST', '/groups', { group_id: 'web-prod' });
  });

  it('adds with PUT and removes with DELETE, asking for the original answer', async () => {
    (WzRequest.apiReq as jest.Mock).mockResolvedValue(reply(['001', '002']));
    await addAgentsToGroup(['001', '002'], 'web');
    await removeAgentsFromGroup(['001'], 'web');
    const [[m1, p1, b1, o1], [m2]] = (WzRequest.apiReq as jest.Mock).mock.calls;
    expect([m1, p1]).toEqual(['PUT', '/agents/group']);
    expect(b1.params).toEqual({ group_id: 'web', agents_list: '001,002', wait_for_complete: true });
    expect(o1).toEqual({ returnOriginalResponse: true });
    expect(m2).toBe('DELETE');
  });

  it('goes in pages and merges the answers, with the failed agents grouped by error', async () => {
    const ids = ['001', '002', '003', '004', '005'];
    (WzRequest.apiReq as jest.Mock)
      .mockResolvedValueOnce(reply(['001', '002'], [{ error: { code: 1701, message: 'no agent' }, id: ['099'] }]))
      .mockResolvedValueOnce(reply(['003', '004'], [{ error: { code: 1701, message: 'no agent' }, id: ['098'] }]))
      .mockResolvedValueOnce(reply(['005'], [{ error: { code: 1710, message: 'no group' }, id: ['097'] }], { message: 'partial' }));
    const result = await changeGroupMembership({ method: 'PUT', agentIds: ids, groupId: 'g', pageSize: 2 });
    expect((WzRequest.apiReq as jest.Mock).mock.calls.map(c => c[2].params.agents_list)).toEqual(['001,002', '003,004', '005']);
    expect(result.affected).toEqual(ids);
    expect(result.failed).toEqual([
      { error: { code: 1701, message: 'no agent' }, id: ['099', '098'] },
      { error: { code: 1710, message: 'no group' }, id: ['097'] },
    ]);
    expect(result.totalFailed).toBe(3);
    expect(result.message).toBe('ok, partial');
  });

  it('merges failed items by code', () => {
    expect(mergeFailed([], [{ error: { code: 1, message: 'a' }, id: ['1'] }])).toHaveLength(1);
  });

  it('explains a permission problem and keeps any other message', () => {
    expect(groupErrorMessage({ message: 'Permission denied: agent:modify_group' })).toMatch(/^No permissions to modify groups/);
    expect(groupErrorMessage({ response: { data: { message: 'boom' } } })).toBe('boom');
    expect(groupErrorMessage({})).toBe('Unknown error');
  });
});
