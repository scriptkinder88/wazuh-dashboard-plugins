/*
 * PDF of the CIS-CAT exclusion register. The PDF is produced by a route of the *customised* wazuh
 * plugin (POST /reports/ciscat/exclusions). With the standard plugin the route does not exist and
 * the call fails with a clear message instead of doing anything.
 */
import { postJson, getToasts } from './services';

const apiId = (): string => {
  const m = document.cookie.match(/(?:^|;\s*)currentApi=([^;]*)/);
  try {
    return m ? JSON.parse(decodeURIComponent(m[1])).id : '';
  } catch {
    return '';
  }
};

export class ReportingService {
  async startCiscatExclusionsReport() {
    try {
      const res: any = await postJson('/reports/ciscat/exclusions', {
        body: JSON.stringify({
          browserTimezone: Intl.DateTimeFormat().resolvedOptions().timeZone,
          apiId: apiId(),
        }),
      });
      getToasts().addSuccess({
        title: 'Report created',
        text: res?.filename ? `File: ${res.filename}` : undefined,
      });
      return true;
    } catch (error: any) {
      const missing = error?.res?.status === 404 || error?.body?.statusCode === 404;
      getToasts().addDanger({
        title: 'The exclusions report is not available',
        text: missing
          ? 'This Wazuh dashboard has the standard wazuh plugin, which has no CIS-CAT report.'
          : error?.body?.message || error?.message,
      });
      return false;
    }
  }
}
