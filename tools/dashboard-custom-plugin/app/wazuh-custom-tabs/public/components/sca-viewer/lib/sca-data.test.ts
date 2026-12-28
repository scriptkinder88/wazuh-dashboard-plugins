import {
  checkFromApiItem,
  checkFromIndexerDoc,
  compareChecks,
  normalizeCompliance,
  normalizeResult,
  parsePoliciesAggregation,
  policyFromApiItem,
  policiesQuery,
} from './sca-data';
import { guardSearchBody } from '../../../../common/indexer/query-guard';

jest.mock('../../../shims/wz-request', () => ({ WzRequest: { apiReq: jest.fn() } }));
jest.mock('../../../services/indexer-client', () => ({
  getCapabilities: jest.fn(),
  searchIndexer: jest.fn(),
  totalOf: jest.fn(),
}));

describe('SCA data', () => {
  it('reads results of both sources', () => {
    expect(normalizeResult('Passed')).toBe('passed');
    expect(normalizeResult('failed')).toBe('failed');
    expect(normalizeResult('Not applicable')).toBe('not_applicable');
    expect(normalizeResult('')).toBe('not_applicable');
    expect(normalizeResult(null)).toBe('not_applicable');
  });

  it('turns the indexer compliance strings into key/value pairs', () => {
    expect(normalizeCompliance(['cis:1.1.1', 'pci_dss_v4:2.2.1,2.2.2', 'cis_family:1 Initial Setup', 'x'])).toEqual([
      { key: 'cis', value: '1.1.1' },
      { key: 'pci_dss_v4', value: '2.2.1,2.2.2' },
      { key: 'cis_family', value: '1 Initial Setup' },
    ]);
    expect(normalizeCompliance([{ key: 'cis', value: '2.2.5' }])).toEqual([{ key: 'cis', value: '2.2.5' }]);
    expect(normalizeCompliance(undefined)).toEqual([]);
  });

  it('builds the same check from an indexer document and an API item', () => {
    const fromIndexer = checkFromIndexerDoc({
      check: {
        id: '25012',
        name: 'Ensure mounting of cramfs is disabled',
        result: 'Failed',
        compliance: ['cis:1.1.1.1', 'cis_family:1 Initial Setup'],
        rules: ['f:/etc/modprobe.d'],
      },
    });
    const fromApi = checkFromApiItem({
      id: 25012,
      title: 'Ensure mounting of cramfs is disabled',
      result: 'failed',
      compliance: [
        { key: 'cis', value: '1.1.1.1' },
        { key: 'cis_family', value: '1 Initial Setup' },
      ],
      rules: ['f:/etc/modprobe.d'],
    });
    expect(fromIndexer).toEqual(fromApi);
    expect(fromIndexer.cis).toBe('1.1.1.1');
    expect(fromIndexer.cisFamilyTitle).toBe('Initial Setup');
  });

  it('takes the number from a CIS-CAT title and strips it', () => {
    const check = checkFromIndexerDoc({ check: { id: 7, name: '5.2.1 Ensure sudo is installed', result: 'Passed' } });
    expect(check.cis).toBe('5.2.1');
    expect(check.title).toBe('Ensure sudo is installed');
  });

  it('keeps a check without a number as it is', () => {
    const check = checkFromIndexerDoc({ check: { id: 9, name: 'Custom rule', result: 'Passed' } });
    expect(check.cis).toBeUndefined();
    expect(check.title).toBe('Custom rule');
  });

  it('orders by number, numerically, then the ones without', () => {
    const mk = (id: string, cis?: string) => ({ id, cis } as any);
    const sorted = [mk('b'), mk('1', '1.10'), mk('2', '1.2'), mk('a'), mk('3', '1.2.1')].sort(compareChecks);
    expect(sorted.map(c => c.cis || c.id)).toEqual(['1.2', '1.2.1', '1.10', 'a', 'b']);
  });

  it('reads the policies aggregation', () => {
    expect(
      parsePoliciesAggregation({
        aggregations: {
          policies: {
            buckets: [
              {
                key: 'cis_rhel9',
                name: { buckets: [{ key: 'CIS RHEL 9' }] },
                result: {
                  buckets: [
                    { key: 'Passed', doc_count: 10 },
                    { key: 'Failed', doc_count: 3 },
                    { key: 'Not applicable', doc_count: 2 },
                  ],
                },
              },
            ],
          },
        },
      }),
    ).toEqual([{ id: 'cis_rhel9', name: 'CIS RHEL 9', passed: 10, failed: 3, notApplicable: 2 }]);
    expect(parsePoliciesAggregation({})).toEqual([]);
  });

  it('reads an API policy', () => {
    expect(policyFromApiItem({ policy_id: 'p', name: 'N', pass: 4, fail: 1, invalid: 2 })).toEqual({
      id: 'p',
      name: 'N',
      passed: 4,
      failed: 1,
      notApplicable: 2,
    });
  });

  it('only builds searches the server guard accepts', () => {
    expect(() => guardSearchBody(policiesQuery('001'))).not.toThrow();
  });
});
