/*
 * The multi-server SCA report as a PDF. The agents the browser asks for are first checked against
 * what the logged-in user can read with the Wazuh server API (the indexer knows nothing of those
 * permissions); the data is then read as that user: from the alerts index on Wazuh 4.x, or from the
 * states index on Wazuh 5.x.
 */
import { schema } from '@osd/config-schema';
import type { IRouter, Logger } from 'opensearch-dashboards/server';
import { apiIdSchema } from './validation';
import { SCA_REPORT_MAX_AGENTS } from '../../common/sca/report-limits';
import { ReportPrinter } from '../lib/report-printer';
import { addScaChecksFromSource } from '../lib/sca-report/sca-report';
import { createAlertsSource } from '../lib/sca-report/sca-request';
import { createStatesSource, SCA_STATES_PATTERN } from '../lib/sca-report/sca-states';
import {
  filterAuthorizedAgentIds,
  ScaReportAgentsError,
} from '../lib/sca-report/sca-authorized-agents';
import { filterSourcePolicies, policyMatcher } from '../lib/sca-report/policy-filter';
import type { ScaSearchContext, ScaSource } from '../lib/sca-report/sca-types';

export const ALERTS_PATTERN = 'wazuh-alerts-*';

const agentId = schema.string({
  minLength: 3,
  maxLength: 12,
  validate: (value: string) => (/^\d{3,12}$/.test(value) ? undefined : 'digits only (3 to 12)'),
});

/** The states index when it has documents (Wazuh 5.x), the alerts index otherwise. */
export const pickSource = async (context: ScaSearchContext): Promise<ScaSource> => {
  try {
    const client: any = context.core.opensearch.client.asCurrentUser;
    const count = await client.count({
      index: SCA_STATES_PATTERN,
      allow_no_indices: true,
      ignore_unavailable: true,
    });
    if ((count?.body?.count ?? count?.count ?? 0) > 0) return createStatesSource(context);
  } catch {
    // no states index, or not readable: use the alerts index
  }
  return createAlertsSource(context, ALERTS_PATTERN, undefined);
};

export const registerScaReportRoute = (router: IRouter, logger: Logger) => {
  router.post(
    {
      path: '/api/wazuh-custom-tabs/reports/sca',
      validate: {
        body: schema.object({
          agents: schema.arrayOf(agentId, { minSize: 1, maxSize: SCA_REPORT_MAX_AGENTS }),
          apiId: apiIdSchema,
          details: schema.boolean({ defaultValue: false }),
          // CIS-CAT report: only the policies of the CIS-CAT bridge (ids when known, else by name)
          ciscatOnly: schema.boolean({ defaultValue: false }),
          policies: schema.arrayOf(schema.string({ maxLength: 128 }), { maxSize: 200, defaultValue: [] }),
        }),
      },
    },
    async (context, request, response) => {
      const { agents, apiId, details, ciscatOnly, policies } = request.body;
      try {
        const authorized = await filterAuthorizedAgentIds(context as any, agents, apiId);
        const baseSource = await pickSource(context as any);
        const source = ciscatOnly
          ? filterSourcePolicies(baseSource, policyMatcher(policies))
          : baseSource;
        const printer = new ReportPrinter(logger as any, {
          header: 'Security configuration assessment',
          footer: `Generated ${new Date().toISOString().slice(0, 10)}`,
        });
        printer.addContentWithNewLine({ text: ciscatOnly ? 'CIS-CAT report' : 'SCA report', style: 'h1' });
        await addScaChecksFromSource(source, printer, authorized, { details });
        const pdf = await printer.print();
        return response.ok({
          body: pdf,
          headers: {
            'content-type': 'application/pdf',
            'content-disposition': `attachment; filename="${ciscatOnly ? 'ciscat' : 'sca'}-report.pdf"`,
            'cache-control': 'no-store',
            // how many of the asked agents the user could read, so the page can say it
            'x-sca-report-agents': `${authorized.length}/${agents.length}`,
          },
        });
      } catch (error) {
        if (error instanceof ScaReportAgentsError) {
          return response.badRequest({ body: { message: error.message } });
        }
        logger.error(`SCA report failed: ${(error as Error)?.message}`);
        return response.customError({
          statusCode: 500,
          body: { message: 'The SCA report could not be created' },
        });
      }
    },
  );
};
