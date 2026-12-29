const mockApiReq = jest.fn();
jest.mock('../shims/wz-request', () => ({ WzRequest: { apiReq: (...a: any[]) => mockApiReq(...a) } }));

import { fetchGroupAgents } from './wazuh-inventory';

describe('fetchGroupAgents', () => {
  it('reads the agents of the group by name and sorts them', async () => {
    mockApiReq.mockResolvedValue({
      data: { data: { affected_items: [{ id: '002', name: 'b' }, { id: '001', name: 'a' }] } },
    });
    const list = await fetchGroupAgents('os-rhel 9');
    expect(mockApiReq.mock.calls[0][1]).toBe('/groups/os-rhel%209/agents');
    expect(mockApiReq.mock.calls[0][2].params.select).toContain('status');
    expect(list.map(a => a.name)).toEqual(['a', 'b']);
  });

  it('returns an empty list when the group has no agents', async () => {
    mockApiReq.mockResolvedValue({ data: { data: { affected_items: [] } } });
    expect(await fetchGroupAgents('empty')).toEqual([]);
  });
});
