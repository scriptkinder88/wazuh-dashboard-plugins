/*
 * SCA policies and checks of one agent, from the indexer (Wazuh 5.x: index wazuh-states-sca) or from
 * the manager API (Wazuh 4.x). Both end up as the same ScaPolicy / ScaCheck, so the table does not
 * care where they came from.
 */
import { resolveCisReference } from '../../../../common/sca/cis-reference';
import { WzRequest } from '../../../shims/wz-request';
import { getCapabilities, searchIndexer, totalOf } from '../../../services/indexer-client';

export type ScaResult = 'passed' | 'failed' | 'not_applicable';

export interface ScaPolicy {
  id: string;
  name: string;
  passed: number;
  failed: number;
  notApplicable: number;
}

export interface ScaCheck {
  id: string;
  title: string;
  result: ScaResult;
  /** Recommendation number ("1.1.1") when the check carries one. */
  cis?: string;
  /** The family of the number, and its title when the check carries it. */
  cisFamily?: string;
  cisFamilyTitle?: string;
  description: string;
  rationale: string;
  remediation: string;
  reason: string;
  rules: string[];
  compliance: Array<{ key: string; value: string }>;
}

/** "Passed", "failed", "Not applicable", "not applicable" and the API's "" all land here. */
export const normalizeResult = (value: unknown): ScaResult => {
  const text = String(value ?? '').toLowerCase().replace(/[\s_-]+/g, ' ').trim();
  if (text === 'passed' || text === 'pass') return 'passed';
  if (text === 'failed' || text === 'fail') return 'failed';
  return 'not_applicable';
};

/**
 * The indexer keeps compliance as a list of "key:value" strings; the API as a list of
 * { key, value }. Only the first colon splits, so a value may contain colons.
 */
export const normalizeCompliance = (raw: unknown): Array<{ key: string; value: string }> => {
  if (!Array.isArray(raw)) return [];
  const out: Array<{ key: string; value: string }> = [];
  for (const entry of raw) {
    if (typeof entry === 'string') {
      const at = entry.indexOf(':');
      if (at > 0) out.push({ key: entry.slice(0, at).trim(), value: entry.slice(at + 1).trim() });
    } else if (entry && typeof entry === 'object' && 'key' in entry) {
      out.push({ key: String((entry as any).key), value: String((entry as any).value ?? '') });
    }
  }
  return out;
};

const text = (value: unknown) => (value === null || value === undefined ? '' : String(value));
const list = (value: unknown): string[] => (Array.isArray(value) ? value.map(text) : []);

const buildCheck = (fields: {
  id: unknown;
  title: unknown;
  result: unknown;
  compliance: unknown;
  description: unknown;
  rationale: unknown;
  remediation: unknown;
  reason: unknown;
  rules: unknown;
}): ScaCheck => {
  const compliance = normalizeCompliance(fields.compliance);
  const cis = resolveCisReference({ title: text(fields.title), compliance });
  return {
    id: text(fields.id),
    // the title without the recommendation number a CIS-CAT import puts in front of it
    title: cis.title || text(fields.title),
    result: normalizeResult(fields.result),
    cis: cis.reference,
    cisFamily: cis.family,
    cisFamilyTitle: cis.familyTitle,
    description: text(fields.description),
    rationale: text(fields.rationale),
    remediation: text(fields.remediation),
    reason: text(fields.reason),
    rules: list(fields.rules),
    compliance,
  };
};

/** A document of wazuh-states-sca. */
export const checkFromIndexerDoc = (doc: any): ScaCheck => {
  const check = doc?.check || {};
  return buildCheck({
    id: check.id,
    title: check.name,
    result: check.result,
    compliance: check.compliance,
    description: check.description,
    rationale: check.rationale,
    remediation: check.remediation,
    reason: check.reason,
    rules: check.rules,
  });
};

/** An item of GET /sca/{agent}/checks/{policy}. */
export const checkFromApiItem = (item: any): ScaCheck =>
  buildCheck({
    id: item?.id,
    title: item?.title,
    result: item?.result,
    compliance: item?.compliance,
    description: item?.description,
    rationale: item?.rationale,
    remediation: item?.remediation,
    reason: item?.reason,
    rules: item?.rules,
  });

/** Compares recommendation numbers numerically; checks without one go last, by id. */
export const compareChecks = (a: ScaCheck, b: ScaCheck): number => {
  if (a.cis && b.cis) {
    const left = a.cis.split('.').map(Number);
    const right = b.cis.split('.').map(Number);
    for (let i = 0; i < Math.max(left.length, right.length); i++) {
      if (left[i] === undefined) return -1;
      if (right[i] === undefined) return 1;
      if (left[i] !== right[i]) return left[i] - right[i];
    }
    return 0;
  }
  if (a.cis) return -1;
  if (b.cis) return 1;
  return a.id.localeCompare(b.id, undefined, { numeric: true });
};

// --- indexer ---------------------------------------------------------------------

export const policiesQuery = (agentId: string) => ({
  size: 0,
  query: { bool: { filter: [{ term: { 'agent.id': agentId } }] } },
  aggs: {
    policies: {
      terms: { field: 'policy.id', size: 200 },
      aggs: {
        name: { terms: { field: 'policy.name', size: 1 } },
        result: { terms: { field: 'check.result', size: 10 } },
      },
    },
  },
});

export const parsePoliciesAggregation = (response: any): ScaPolicy[] => {
  const buckets: any[] = response?.aggregations?.policies?.buckets || [];
  return buckets.map(bucket => {
    const counts = { passed: 0, failed: 0, notApplicable: 0 };
    for (const r of bucket.result?.buckets || []) {
      const kind = normalizeResult(r.key);
      if (kind === 'passed') counts.passed += r.doc_count;
      else if (kind === 'failed') counts.failed += r.doc_count;
      else counts.notApplicable += r.doc_count;
    }
    return {
      id: String(bucket.key),
      name: String(bucket.name?.buckets?.[0]?.key ?? bucket.key),
      ...counts,
    };
  });
};

export const checksQuery = (agentId: string, policyId: string, from: number, size: number) => ({
  from,
  size,
  query: {
    bool: {
      filter: [{ term: { 'agent.id': agentId } }, { term: { 'policy.id': policyId } }],
    },
  },
  sort: [{ 'check.id': { order: 'asc', unmapped_type: 'keyword' } }],
});

/** Checks come in pages of this size; a policy never has more than about this many times PAGES. */
export const CHECKS_PAGE = 500;
export const CHECKS_MAX_PAGES = 20;

const loadPoliciesIndexer = async (agentId: string) =>
  parsePoliciesAggregation(await searchIndexer('sca', policiesQuery(agentId)));

const loadChecksIndexer = async (agentId: string, policyId: string): Promise<ScaCheck[]> => {
  const checks: ScaCheck[] = [];
  for (let page = 0; page < CHECKS_MAX_PAGES; page++) {
    const response = await searchIndexer(
      'sca',
      checksQuery(agentId, policyId, page * CHECKS_PAGE, CHECKS_PAGE),
    );
    const hits = response.hits.hits.map(hit => checkFromIndexerDoc(hit._source));
    checks.push(...hits);
    if (hits.length < CHECKS_PAGE || checks.length >= totalOf(response)) break;
  }
  return checks;
};

// --- manager API -----------------------------------------------------------------

const apiItems = (response: any): any[] => response?.data?.data?.affected_items || [];

export const policyFromApiItem = (item: any): ScaPolicy => ({
  id: text(item?.policy_id),
  name: text(item?.name) || text(item?.policy_id),
  passed: Number(item?.pass) || 0,
  failed: Number(item?.fail) || 0,
  notApplicable: Number(item?.invalid) || 0,
});

const loadPoliciesApi = async (agentId: string) =>
  apiItems(await WzRequest.apiReq('GET', `/sca/${encodeURIComponent(agentId)}`, {})).map(
    policyFromApiItem,
  );

/** The API serves at most 500 checks per call. */
const loadChecksApi = async (agentId: string, policyId: string): Promise<ScaCheck[]> => {
  const checks: ScaCheck[] = [];
  for (let page = 0; page < CHECKS_MAX_PAGES; page++) {
    const response: any = await WzRequest.apiReq(
      'GET',
      `/sca/${encodeURIComponent(agentId)}/checks/${encodeURIComponent(policyId)}`,
      { params: { limit: CHECKS_PAGE, offset: page * CHECKS_PAGE } },
    );
    const items = apiItems(response);
    checks.push(...items.map(checkFromApiItem));
    const total = response?.data?.data?.total_affected_items ?? 0;
    if (items.length < CHECKS_PAGE || checks.length >= total) break;
  }
  return checks;
};

// --- choice ----------------------------------------------------------------------

export interface ScaSource {
  kind: 'indexer' | 'api';
  loadPolicies: (agentId: string) => Promise<ScaPolicy[]>;
  loadChecks: (agentId: string, policyId: string) => Promise<ScaCheck[]>;
}

export const getScaSource = async (): Promise<ScaSource> =>
  (await getCapabilities()).sca
    ? { kind: 'indexer', loadPolicies: loadPoliciesIndexer, loadChecks: loadChecksIndexer }
    : { kind: 'api', loadPolicies: loadPoliciesApi, loadChecks: loadChecksApi };
