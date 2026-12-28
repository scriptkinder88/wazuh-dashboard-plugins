/*
 * Reads of the Wazuh states indices (SCA, FIM) through the app's own server route. Wazuh 5.x keeps
 * that data in the indexer; Wazuh 4.x serves it from the manager API, so callers ask
 * `getCapabilities()` first and fall back to the API when an index has no documents.
 */
import type { IndexerTarget } from '../../common/indexer/query-guard';
import { getJson, postJson } from '../shims/services';

const BASE = '/api/wazuh-custom-tabs/indexer';

export type Capabilities = Record<IndexerTarget, boolean>;

const NONE: Capabilities = { sca: false, 'fim-files': false };

let cached: Promise<Capabilities> | undefined;

/** Which indices have documents. Any failure (no server part, no permission) reads as "none". */
export const getCapabilities = (): Promise<Capabilities> => {
  if (!cached) {
    cached = (async () => ({ ...NONE, ...(await getJson(`${BASE}/capabilities`)) }))().catch(
      () => ({ ...NONE }),
    );
  }
  return cached;
};

/** Forgets the answer, so the next call asks again (tests, and after a failed search). */
export const resetCapabilities = () => {
  cached = undefined;
};

export interface SearchResponse<T = any> {
  hits: { total: { value: number } | number; hits: Array<{ _source: T }> };
  aggregations?: Record<string, any>;
}

export const searchIndexer = async <T = any>(
  target: IndexerTarget,
  body: Record<string, unknown>,
): Promise<SearchResponse<T>> =>
  postJson(`${BASE}/search`, { body: JSON.stringify({ target, body }) });

export const totalOf = (response: SearchResponse): number => {
  const total = response?.hits?.total;
  return typeof total === 'number' ? total : total?.value ?? 0;
};
