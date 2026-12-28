/*
 * The CIS-CAT exclusion register as a PDF: every excluded check with its reason, ticket and owner.
 * The list is read with the Wazuh server API as the logged-in user, so the register shows only what
 * that user may read.
 */
import { schema } from '@osd/config-schema';
import type { IRouter, Logger } from 'opensearch-dashboards/server';
import { apiIdSchema } from './validation';
import { ReportPrinter } from '../lib/report-printer';
import {
  ExclusionRegisterUnavailable,
  addExclusionRegisterToReport,
  fetchExclusionRegister,
} from '../lib/ciscat-report/ciscat-exclusions-report';

/** "28/12/2026, 11:45:03 UTC" in the browser's time zone, or ISO when the zone is not valid. */
export const formatGeneratedAt = (browserTimezone?: string, now = new Date()): string => {
  try {
    return now.toLocaleString('en-GB', { timeZone: browserTimezone || 'UTC', timeZoneName: 'short' });
  } catch {
    return now.toISOString();
  }
};

export const registerCiscatReportRoute = (router: IRouter, logger: Logger) => {
  router.post(
    {
      path: '/api/wazuh-custom-tabs/reports/ciscat-exclusions',
      validate: {
        body: schema.object({
          apiId: apiIdSchema,
          browserTimezone: schema.maybe(schema.string({ maxLength: 64 })),
        }),
      },
    },
    async (context, request, response) => {
      const { apiId, browserTimezone } = request.body;
      try {
        const register = await fetchExclusionRegister(context, apiId);
        const printer = new ReportPrinter(logger as any, {
          header: 'CIS-CAT exclusion register',
          footer: `Generated ${new Date().toISOString().slice(0, 10)}`,
        });
        addExclusionRegisterToReport(printer, register, formatGeneratedAt(browserTimezone));
        const pdf = await printer.print();
        return response.ok({
          body: pdf,
          headers: {
            'content-type': 'application/pdf',
            'content-disposition': 'attachment; filename="ciscat-exclusions.pdf"',
            'cache-control': 'no-store',
          },
        });
      } catch (error) {
        if (error instanceof ExclusionRegisterUnavailable) {
          return response.badRequest({ body: { message: error.message } });
        }
        logger.error(`CIS-CAT exclusions report failed: ${(error as Error)?.message}`);
        return response.customError({
          statusCode: 500,
          body: { message: 'The exclusion register could not be created' },
        });
      }
    },
  );
};
