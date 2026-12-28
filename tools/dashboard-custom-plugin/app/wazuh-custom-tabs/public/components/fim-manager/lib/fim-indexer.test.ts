import { parsePathTest, pathFilter, pathTestQuery } from './fim-indexer';
import { guardSearchBody } from '../../../../common/indexer/query-guard';

describe('FIM path test on the indexer', () => {
  it('matches the path and what is below it, not a sibling with the same start', () => {
    expect(pathFilter('/etc/ssh/')).toEqual({
      bool: {
        minimum_should_match: 1,
        should: [{ term: { 'file.path': '/etc/ssh' } }, { prefix: { 'file.path': '/etc/ssh/' } }],
      },
    });
  });

  it('uses a backslash below a Windows path', () => {
    const should = (pathFilter('C:\\Windows\\System32\\') as any).bool.should;
    expect(should[1]).toEqual({ prefix: { 'file.path': 'C:\\Windows\\System32\\' } });
  });

  it('builds a search the server guard accepts', () => {
    expect(() => guardSearchBody(pathTestQuery('/etc', ['001', '002']))).not.toThrow();
  });

  it('reads the buckets and leaves out the agents without documents', () => {
    const stats = parsePathTest({
      aggregations: {
        agents: {
          buckets: [
            { key: '001', under: { doc_count: 42 }, last: { value_as_string: '2026-12-28T10:00:00.000Z' } },
            { key: '002', under: { doc_count: 0 }, last: { value: null } },
          ],
        },
      },
    });
    expect(stats.get('001')).toEqual({ files: 42, lastScan: '2026-12-28T10:00:00.000Z' });
    expect(stats.get('002')).toEqual({ files: 0, lastScan: '' });
    expect(stats.has('003')).toBe(false);
    expect(parsePathTest({}).size).toBe(0);
  });
});
