/*
 * What the app lets the browser ask the indexer. The server route runs the search with the
 * credentials of the logged-in user, so the security plugin still decides which documents can be
 * read; this guard only keeps the route from being a general search proxy.
 */

/** Names the browser may ask for, and the index pattern each one stands for. */
export const INDEXER_TARGETS = {
  sca: 'wazuh-states-sca*',
  'fim-files': 'wazuh-states-fim-files*',
} as const;

export type IndexerTarget = keyof typeof INDEXER_TARGETS;

export const isIndexerTarget = (value: unknown): value is IndexerTarget =>
  typeof value === 'string' &&
  Object.prototype.hasOwnProperty.call(INDEXER_TARGETS, value);

/** Largest page of one search and largest `from + size` the indexer accepts by default. */
export const MAX_PAGE_SIZE = 500;
export const MAX_WINDOW = 10000;
/** Largest number of buckets one aggregation may ask for. */
export const MAX_BUCKETS = 1000;
const MAX_DEPTH = 12;

const ALLOWED_KEYS = [
  'query',
  'size',
  'from',
  'sort',
  'aggs',
  '_source',
  'track_total_hits',
];

/*
 * Keys that run code, read other indices or build fields at search time. `index`/`indices` are the
 * terms-lookup and more-like-this ways to read a document from another index.
 */
const FORBIDDEN_KEYS = new Set([
  'script',
  'script_fields',
  'script_score',
  'scripted_metric',
  'runtime_mappings',
  'stored_fields',
  'more_like_this',
  'percolate',
  'wrapper',
  'index',
  'indices',
  '_index',
  'pinned',
]);

const isPlainObject = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

const scan = (value: unknown, depth: number): void => {
  if (depth > MAX_DEPTH) {
    throw new Error('The search is nested too deeply');
  }
  if (Array.isArray(value)) {
    value.forEach(item => scan(item, depth + 1));
    return;
  }
  if (!isPlainObject(value)) {
    return;
  }
  for (const [key, child] of Object.entries(value)) {
    if (FORBIDDEN_KEYS.has(key)) {
      throw new Error(`"${key}" is not allowed in a search`);
    }
    // "size" of a terms aggregation is a bucket count; of the search, a page size
    if (key === 'size' && typeof child === 'number' && child > MAX_BUCKETS) {
      if (depth > 1) {
        throw new Error(`An aggregation may not ask for more than ${MAX_BUCKETS} buckets`);
      }
    }
    scan(child, depth + 1);
  }
};

/** The search body as it may be sent, or an Error saying why not. */
export const guardSearchBody = (body: unknown): Record<string, unknown> => {
  if (!isPlainObject(body)) {
    throw new Error('The search must be an object');
  }
  for (const key of Object.keys(body)) {
    if (!ALLOWED_KEYS.includes(key)) {
      throw new Error(`"${key}" is not allowed at the top of a search`);
    }
  }
  const size = body.size === undefined ? 10 : body.size;
  const from = body.from === undefined ? 0 : body.from;
  if (!Number.isInteger(size) || (size as number) < 0 || (size as number) > MAX_PAGE_SIZE) {
    throw new Error(`size must be an integer between 0 and ${MAX_PAGE_SIZE}`);
  }
  if (!Number.isInteger(from) || (from as number) < 0) {
    throw new Error('from must be a non-negative integer');
  }
  if ((from as number) + (size as number) > MAX_WINDOW) {
    throw new Error(`from + size may not pass ${MAX_WINDOW}`);
  }
  scan(body, 0);
  return { ...body, size, from };
};
