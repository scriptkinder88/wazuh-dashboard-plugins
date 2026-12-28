import { addScaChecksFromSource } from './sca-report';
import { createStatesSource, documentFromState } from './sca-states';

const state = (agent: string, policy: string, id: string, result: string, extra: any = {}) => ({
  agent: { id: agent, name: `server-${agent}` },
  policy: { id: policy.toLowerCase().replace(/\s+/g, '_'), name: policy },
  check: { id, name: `Check ${id}`, result, compliance: ['cis:1.1.' + id], ...extra },
  state: { modified_at: '2026-12-28T10:00:00.000Z' },
});

describe('SCA states source (Wazuh 5.x)', () => {
  it('shapes a state document like the event the report reads', () => {
    const shaped: any = documentFromState(
      state('001', 'CIS RHEL 9', '1', 'Failed', { compliance: ['cis:1.1.1', 'cis_family:1 Initial Setup'] }),
    );
    expect(shaped.agent).toMatchObject({ id: '001', name: 'server-001' });
    expect(shaped.data.sca.policy).toBe('CIS RHEL 9');
    expect(shaped.data.sca.check.result).toBe('Failed');
    expect(shaped.data.sca.check.compliance).toEqual([
      { key: 'cis', value: '1.1.1' },
      { key: 'cis_family', value: '1 Initial Setup' },
    ]);
  });

  const docs = [
    state('001', 'CIS RHEL 9', '1', 'Passed'),
    state('001', 'CIS RHEL 9', '2', 'Failed'),
    state('002', 'CIS RHEL 9', '1', 'Failed'),
    state('002', 'CIS RHEL 9', '2', 'Not applicable'),
  ];

  /** A search client that answers the three aggregations of the source from `docs`. */
  const client = () => ({
    core: {
      opensearch: {
        client: {
          asCurrentUser: {
            search: jest.fn(async ({ body }: any) => {
              const wanted: string[] = body.query.bool.filter[0].terms['agent.id'];
              const mine = docs.filter(d => wanted.includes(d.agent.id));
              const aggs = body.aggs || {};
              if (aggs.sca_agents) {
                const ids = [...new Set(mine.map(d => d.agent.id))];
                return {
                  body: {
                    aggregations: {
                      sca_agents: {
                        buckets: ids.map(id => ({
                          key: id,
                          latest: { hits: { hits: [{ _source: mine.find(d => d.agent.id === id) }] } },
                        })),
                      },
                    },
                  },
                };
              }
              if (aggs.sca_policy_summaries) {
                const groups = new Map<string, any[]>();
                mine.forEach(d => groups.set(`${d.agent.id}`, [...(groups.get(d.agent.id) || []), d]));
                return {
                  body: {
                    aggregations: {
                      sca_policy_summaries: {
                        buckets: [...groups].map(([agent, list]) => {
                          const by: Record<string, number> = {};
                          list.forEach(d => (by[d.check.result] = (by[d.check.result] || 0) + 1));
                          return {
                            key: { agent_id: agent, policy: 'CIS RHEL 9' },
                            results: { buckets: Object.entries(by).map(([key, doc_count]) => ({ key, doc_count })) },
                            modified: { value_as_string: '2026-12-28T10:00:00.000Z' },
                          };
                        }),
                      },
                    },
                  },
                };
              }
              return {
                body: {
                  aggregations: {
                    sca_checks: {
                      buckets: mine.map(d => ({
                        key: { agent_id: d.agent.id, policy: d.policy.name, check_id: d.check.id },
                        latest: { hits: { hits: [{ _source: d }] } },
                      })),
                    },
                  },
                },
              };
            }),
          },
        },
      },
    },
  });

  const printer = () => ({
    logger: { debug: jest.fn() },
    addContent: jest.fn().mockReturnThis(),
    addContentWithNewLine: jest.fn().mockReturnThis(),
    addSimpleTable: jest.fn().mockReturnThis(),
    addNewLine: jest.fn().mockReturnThis(),
  });

  it('builds the multi-server report from state documents and says what the numbers are', async () => {
    const context: any = client();
    const p: any = printer();
    await addScaChecksFromSource(createStatesSource(context), p, ['001', '002'], { details: true });

    const text = JSON.stringify([p.addContentWithNewLine.mock.calls, p.addContent.mock.calls]);
    expect(text).toContain('Wazuh 5 keeps no scan total');
    expect(text).not.toContain('match their latest indexed SCA scan summary');
    const tables = p.addSimpleTable.mock.calls.map((c: any) => c[0]);
    const servers = tables.find((t: any) => String(t.title).startsWith('Selected server results'));
    expect(servers.items).toHaveLength(2);
    const byId = Object.fromEntries(servers.items.map((i: any) => [i.id, i]));
    expect(byId['001']).toMatchObject({ passed: 1, failed: 1, controls: 2, score: '50%' });
    expect(byId['002']).toMatchObject({ passed: 0, failed: 1, notApplicable: 1, score: '0%' });
    // every query is restricted to the agents of the report
    for (const [args] of context.core.opensearch.client.asCurrentUser.search.mock.calls) {
      expect(args.body.query.bool.filter[0].terms['agent.id']).toEqual(['001', '002']);
    }
  });
});
