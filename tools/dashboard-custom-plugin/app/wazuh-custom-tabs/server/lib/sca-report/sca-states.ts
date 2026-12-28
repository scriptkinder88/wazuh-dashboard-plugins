/*
 * SCA data of Wazuh 5.x: the indexer keeps one current document per agent and check in
 * wazuh-states-sca (the agent persists its own state), not a stream of events. This turns those
 * documents into the entries the report reads from the alerts index on 4.x.
 */
import { normalizeCompliance } from '../../../common/sca/compliance';
import {
  CompositeBucket,
  CompositeKey,
  ScaAgentInfo,
  ScaCheckEntry,
  ScaPolicySummary,
  ScaSearchContext,
  ScaSource,
  TermsBucket,
} from './sca-types';
import { normalizeAgentIds } from './sca-report-model';

export const SCA_STATES_PATTERN = 'wazuh-states-sca*';
const PAGE = 1000;
const AGENT_LIMIT = 10000;
const LATEST = { size: 1, sort: [{ 'state.modified_at': { order: 'desc' } }] };

const agentFilter = (agentIds: string[]) => ({
  bool: { filter: [{ terms: { 'agent.id': agentIds } }] },
});

const run = async (context: ScaSearchContext, body: Record<string, unknown>) => {
  const response: any = await context.core.opensearch.client.asCurrentUser.search({
    index: SCA_STATES_PATTERN,
    body: { size: 0, ...body },
  });
  return response?.body?.aggregations || response?.aggregations || {};
};

const pagesOf = async (
  context: ScaSearchContext,
  name: string,
  query: Record<string, unknown>,
  sources: unknown[],
  sub: Record<string, unknown>,
  onBucket: (bucket: CompositeBucket & Record<string, any>) => Promise<void> | void,
) => {
  let afterKey: CompositeKey | undefined;
  do {
    const composite: Record<string, unknown> = { size: PAGE, sources };
    if (afterKey) composite.after = afterKey;
    const aggregations = await run(context, { query, aggs: { [name]: { composite, aggs: sub } } });
    const buckets: Array<CompositeBucket & Record<string, any>> = aggregations[name]?.buckets || [];
    for (const bucket of buckets) await onBucket(bucket);
    afterKey = buckets.length ? aggregations[name]?.after_key : undefined;
  } while (afterKey);
};

const toNumber = (value: unknown) => (Number.isFinite(Number(value)) ? Number(value) : 0);

/** The latest state document of a check, as the alerts-shaped source the report reads. */
export const documentFromState = (doc: any) => ({
  timestamp: doc?.state?.modified_at,
  agent: {
    id: doc?.agent?.id,
    name: doc?.agent?.name,
    ip: doc?.agent?.ip || (Array.isArray(doc?.host?.ip) ? doc.host.ip[0] : doc?.host?.ip),
  },
  data: {
    sca: {
      policy: doc?.policy?.name || doc?.policy?.id,
      policy_id: doc?.policy?.id,
      check: {
        id: doc?.check?.id,
        title: doc?.check?.name,
        result: doc?.check?.result,
        reason: doc?.check?.reason ?? undefined,
        rationale: doc?.check?.rationale,
        remediation: doc?.check?.remediation,
        description: doc?.check?.description,
        compliance: normalizeCompliance(doc?.check?.compliance),
      },
    },
  },
});

export const createStatesSource = (context: ScaSearchContext): ScaSource => ({
  label: SCA_STATES_PATTERN,
  wording: {
    posture:
      'Current SCA posture for the selected server scope, from the state that each agent keeps in the indexer.',
    coverageOk:
      'Every selected server has SCA state in the indexer. Counts and scores are taken from that state; Wazuh 5 keeps no scan total to verify them against.',
    coverageIssues: count =>
      `${count} selected server${count === 1 ? ' has' : 's have'} no SCA state in the indexer.`,
    reconstructed:
      'SCA state is read from the indexer: one current record per check on each server. A policy is shown as complete when it has records.',
  },

  getAgentInventory: async agentIds => {
    const ids = normalizeAgentIds(agentIds);
    const inventory = new Map<string, ScaAgentInfo>();
    if (!ids.length) return inventory;
    const aggregations = await run(context, {
      query: agentFilter(ids),
      aggs: {
        sca_agents: {
          terms: { field: 'agent.id', size: Math.min(Math.max(ids.length, 1), AGENT_LIMIT) },
          aggs: { latest: { top_hits: { ...LATEST, _source: { includes: ['agent', 'host.ip', 'state.modified_at'] } } } },
        },
      },
    });
    for (const bucket of (aggregations.sca_agents?.buckets || []) as TermsBucket[]) {
      const doc: any = bucket?.latest?.hits?.hits?.[0]?._source || {};
      const shaped = documentFromState(doc);
      const id = String(shaped.agent.id || bucket.key || '');
      if (id) {
        inventory.set(id, {
          id,
          name: shaped.agent.name || '',
          ip: shaped.agent.ip || '',
          timestamp: shaped.timestamp,
        });
      }
    }
    return inventory;
  },

  // The counts of each policy on each agent, from the state documents themselves.
  getLatestPolicySummaries: async agentIds => {
    const ids = normalizeAgentIds(agentIds);
    const summaries = new Map<string, ScaPolicySummary>();
    if (!ids.length) return summaries;
    await pagesOf(
      context,
      'sca_policy_summaries',
      agentFilter(ids),
      [{ agent_id: { terms: { field: 'agent.id' } } }, { policy: { terms: { field: 'policy.name' } } }],
      {
        results: { terms: { field: 'check.result', size: 10 } },
        policy_id: { terms: { field: 'policy.id', size: 1 } },
        modified: { max: { field: 'state.modified_at' } },
      },
      bucket => {
        const agentId = String(bucket.key?.agent_id || '');
        const policyKey = String(bucket.key?.policy || '');
        if (!agentId || !policyKey) return;
        let passed = 0;
        let failed = 0;
        let invalid = 0;
        for (const r of bucket.results?.buckets || []) {
          const name = String(r.key).toLowerCase();
          if (name === 'passed' || name === 'pass') passed += r.doc_count;
          else if (name === 'failed' || name === 'fail') failed += r.doc_count;
          else invalid += r.doc_count;
        }
        const total = passed + failed + invalid;
        summaries.set(`${agentId}::${policyKey}`, {
          agentId,
          policyKey,
          policy: policyKey,
          policyId: bucket.policy_id?.buckets?.[0]?.key ? String(bucket.policy_id.buckets[0].key) : undefined,
          totalChecks: total,
          passed,
          failed,
          invalid,
          score: passed + failed > 0 ? Math.round((passed / (passed + failed)) * 100) : null,
          timestamp: bucket.modified?.value_as_string,
        });
      },
    );
    return summaries;
  },

  forEachLatestCheck: async (agentIds, onCheck) => {
    const ids = normalizeAgentIds(agentIds);
    if (!ids.length) return;
    await pagesOf(
      context,
      'sca_checks',
      agentFilter(ids),
      [
        { agent_id: { terms: { field: 'agent.id' } } },
        { policy: { terms: { field: 'policy.name' } } },
        { check_id: { terms: { field: 'check.id' } } },
      ],
      { latest: { top_hits: { ...LATEST, _source: { excludes: ['wazuh', 'checksum'] } } } },
      async bucket => {
        const doc = bucket?.latest?.hits?.hits?.[0]?._source;
        if (!doc) return;
        await onCheck({ key: bucket.key || {}, source: documentFromState(doc) } as ScaCheckEntry);
      },
    );
  },
});
