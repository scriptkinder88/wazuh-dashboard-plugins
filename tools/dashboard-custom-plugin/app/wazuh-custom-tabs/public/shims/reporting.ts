/*
 * PDF of the CIS-CAT exclusion register, made by this app's own server route
 * (POST /api/wazuh-custom-tabs/reports/ciscat-exclusions): no other Wazuh plugin is involved.
 */
import { getToasts, postForFile } from './services';
import { prepareApi } from './wz-request';
import { downloadBlob } from '../components/sca-report/lib/sca-report-api';

export class ReportingService {
  async startCiscatExclusionsReport() {
    try {
      const apiId = await prepareApi();
      const { blob } = await postForFile('/api/wazuh-custom-tabs/reports/ciscat-exclusions', {
        body: JSON.stringify({
          apiId,
          browserTimezone: Intl.DateTimeFormat().resolvedOptions().timeZone,
        }),
      });
      const stamp = new Date().toISOString().slice(0, 16).replace(/[-:T]/g, '');
      const filename = `ciscat-exclusions-${stamp}.pdf`;
      downloadBlob(blob, filename);
      getToasts().addSuccess({ title: 'Report created', text: `File: ${filename}` });
      return true;
    } catch (error: any) {
      getToasts().addDanger({
        title: 'The exclusions report is not available',
        text: error?.body?.message || error?.message,
      });
      return false;
    }
  }
}
