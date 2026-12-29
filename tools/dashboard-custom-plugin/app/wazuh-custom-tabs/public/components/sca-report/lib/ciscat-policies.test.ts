const mockExistingLists = jest.fn();
const mockReadList = jest.fn();
jest.mock('../../ciscat/lib/lists-api', () => ({
  existingLists: (...a: any[]) => mockExistingLists(...a),
  readList: (...a: any[]) => mockReadList(...a),
}));

import { readCiscatPolicyIds } from './ciscat-policies';

describe('readCiscatPolicyIds', () => {
  it('returns the policy ids of the OS list, skipping empty ones', async () => {
    mockExistingLists.mockResolvedValue(new Set(['ciscat-oskeys']));
    mockReadList.mockResolvedValue({
      records: { a: { policy_id: 'cis_x' }, b: { policy_id: '' }, c: {}, d: { policy_id: 'cis_y' } },
    });
    expect(await readCiscatPolicyIds()).toEqual(['cis_x', 'cis_y']);
  });

  it('returns nothing when the lists cannot be read, so the name filter applies', async () => {
    mockExistingLists.mockRejectedValue(new Error('no lists API'));
    expect(await readCiscatPolicyIds()).toEqual([]);
  });
});
