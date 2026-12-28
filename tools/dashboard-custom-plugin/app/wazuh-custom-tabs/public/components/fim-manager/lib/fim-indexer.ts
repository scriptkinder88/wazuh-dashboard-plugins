/*
 * "Is this path monitored on these agents?" answered from wazuh-states-fim-files (Wazuh 5.x), where
 * the manager API has no /syscheck any more. The index holds one document per agent and path.
 */

export interface FimPathStat {
  files: number;
  /** Latest time the agent reported a state document, an upper bound of its last scan. */
  lastScan: string;
}

const trimSeparators = (path: string) => path.trim().replace(/[\\/]+$/, '');

/** The path itself, and anything below it with the separator the path uses. */
export const pathFilter = (prefix: string) => {
  const base = trimSeparators(prefix);
  const separators = base.includes('\\') && !base.includes('/') ? ['\\'] : ['/'];
  return {
    bool: {
      minimum_should_match: 1,
      should: [
        { term: { 'file.path': base } },
        ...separators.map(sep => ({ prefix: { 'file.path': `${base}${sep}` } })),
      ],
    },
  };
};

export const pathTestQuery = (prefix: string, agentIds: string[]) => ({
  size: 0,
  query: { bool: { filter: [{ terms: { 'agent.id': agentIds } }] } },
  aggs: {
    agents: {
      terms: { field: 'agent.id', size: Math.max(agentIds.length, 1) },
      aggs: {
        under: { filter: pathFilter(prefix) },
        last: { max: { field: 'state.modified_at' } },
      },
    },
  },
});

/** Per agent id; an agent with no document at all is absent from the map. */
export const parsePathTest = (response: any): Map<string, FimPathStat> => {
  const out = new Map<string, FimPathStat>();
  for (const bucket of response?.aggregations?.agents?.buckets || []) {
    out.set(String(bucket.key), {
      files: bucket.under?.doc_count ?? 0,
      lastScan: bucket.last?.value_as_string || '',
    });
  }
  return out;
};
