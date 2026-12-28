/*
 * Read-only access to the Wazuh states indices (SCA, FIM) for Wazuh 5.x, where the manager API no
 * longer serves them. The search runs as the logged-in user: the security plugin decides what that
 * user may read. The browser names a target, never an index.
 */
import { schema } from '@osd/config-schema';
import type { IRouter } from 'opensearch-dashboards/server';
import {
  guardSearchBody,
  INDEXER_TARGETS,
  IndexerTarget,
  isIndexerTarget,
} from '../../common/indexer/query-guard';

const BASE = '/api/wazuh-custom-tabs/indexer';

const statusOf = (error: any): number => {
  const status = error?.meta?.statusCode ?? error?.statusCode;
  return Number.isInteger(status) && status >= 400 && status < 600 ? status : 500;
};

export const registerIndexerRoutes = (router: IRouter) => {
  // Which of the indices have documents: the browser picks the indexer or the manager API from it.
  router.get({ path: `${BASE}/capabilities`, validate: false }, async (context, _request, response) => {
    const client = context.core.opensearch.client.asCurrentUser;
    const result: Record<string, boolean> = {};
    for (const target of Object.keys(INDEXER_TARGETS) as IndexerTarget[]) {
      try {
        const count = await client.count({
          index: INDEXER_TARGETS[target],
          allow_no_indices: true,
          ignore_unavailable: true,
        });
        result[target] = (count.body?.count ?? 0) > 0;
      } catch {
        result[target] = false;
      }
    }
    return response.ok({ body: result });
  });

  router.post(
    {
      path: `${BASE}/search`,
      validate: {
        body: schema.object({
          target: schema.string(),
          body: schema.recordOf(schema.string(), schema.any()),
        }),
      },
    },
    async (context, request, response) => {
      const { target, body } = request.body;
      if (!isIndexerTarget(target)) {
        return response.badRequest({ body: { message: 'Unknown target' } });
      }
      let guarded;
      try {
        guarded = guardSearchBody(body);
      } catch (error) {
        return response.badRequest({ body: { message: (error as Error).message } });
      }
      try {
        const result = await context.core.opensearch.client.asCurrentUser.search({
          index: INDEXER_TARGETS[target],
          body: guarded,
          allow_no_indices: true,
          ignore_unavailable: true,
        });
        return response.ok({ body: result.body });
      } catch (error) {
        const status = statusOf(error);
        // The indexer's message can echo the query; keep the answer short.
        return response.customError({
          statusCode: status,
          body: { message: status === 403 ? 'Not allowed to read this index' : 'The search failed' },
        });
      }
    },
  );
};
