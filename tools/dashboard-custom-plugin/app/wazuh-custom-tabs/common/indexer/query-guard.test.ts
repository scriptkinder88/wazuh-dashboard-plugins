import { guardSearchBody, INDEXER_TARGETS, isIndexerTarget, MAX_PAGE_SIZE } from './query-guard';

describe('indexer query guard', () => {
  it('only names the two states indices', () => {
    expect(Object.keys(INDEXER_TARGETS).sort()).toEqual(['fim-files', 'sca']);
    expect(isIndexerTarget('sca')).toBe(true);
    expect(isIndexerTarget('.kibana')).toBe(false);
    expect(isIndexerTarget('constructor')).toBe(false);
    expect(isIndexerTarget(undefined)).toBe(false);
  });

  it('accepts a normal search and fills in the page', () => {
    const body = guardSearchBody({
      query: { bool: { filter: [{ term: { 'agent.id': '001' } }] } },
      aggs: { p: { terms: { field: 'policy.id', size: 100 } } },
    });
    expect(body.size).toBe(10);
    expect(body.from).toBe(0);
  });

  it.each([
    [{ query: { script: { script: 'x' } } }],
    [{ script_fields: { a: { script: 'x' } } }],
    [{ runtime_mappings: {} }],
    [{ query: { terms: { 'agent.id': { index: 'secrets', id: '1', path: 'x' } } } }],
    [{ query: { more_like_this: { like: [{ _index: 'a', _id: '1' }] } } }],
    [{ aggs: { a: { scripted_metric: {} } } }],
    [{ highlight: {} }],
    [{ size: MAX_PAGE_SIZE + 1 }],
    [{ size: -1 }],
    [{ size: 1.5 }],
    [{ from: 9900, size: 500 }],
    [{ aggs: { a: { terms: { field: 'agent.id', size: 5000 } } } }],
    ['{"query":{}}'],
    [null],
    [[]],
  ])('refuses %j', body => {
    expect(() => guardSearchBody(body)).toThrow();
  });

  it('refuses a search nested too deeply', () => {
    let nested: any = { match_all: {} };
    for (let i = 0; i < 20; i++) nested = { bool: { filter: nested } };
    expect(() => guardSearchBody({ query: nested })).toThrow(/deeply/);
  });

  it('does not let a key such as __proto__ through as a target', () => {
    expect(isIndexerTarget('__proto__')).toBe(false);
  });
});
