import { SCA_REPORT_MAX_AGENTS } from '../../../../common/sca/report-limits';
import { postForFile } from '../../../shims/services';
import { prepareApi } from '../../../shims/wz-request';

export interface ScaReportResult {
  blob: Blob;
  /** Servers in the report out of the ones asked: some may not be readable with the user's permissions. */
  included: number;
  asked: number;
  filename: string;
}

/** Asks the server for the PDF of the selected servers. */
export const requestScaReport = async (
  agentIds: string[],
  details: boolean,
  ciscat?: { policies: string[] },
): Promise<ScaReportResult> => {
  const ids = [...new Set(agentIds)];
  if (!ids.length) throw new Error('Select at least one server');
  if (ids.length > SCA_REPORT_MAX_AGENTS) {
    throw new Error(`An SCA report can include at most ${SCA_REPORT_MAX_AGENTS} servers`);
  }
  const apiId = await prepareApi();
  const { blob, headers } = await postForFile('/api/wazuh-custom-tabs/reports/sca', {
    body: JSON.stringify({
      agents: ids,
      apiId,
      details,
      ...(ciscat ? { ciscatOnly: true, policies: ciscat.policies } : {}),
    }),
  });
  const [included, asked] = String(headers.get('x-sca-report-agents') || '')
    .split('/')
    .map(Number);
  const stamp = new Date().toISOString().slice(0, 16).replace(/[-:T]/g, '');
  return {
    blob,
    included: Number.isFinite(included) ? included : ids.length,
    asked: Number.isFinite(asked) ? asked : ids.length,
    filename: `${ciscat ? 'ciscat' : 'sca'}-report-${stamp}.pdf`,
  };
};

/** Hands the file to the browser as a download. */
export const downloadBlob = (blob: Blob, filename: string) => {
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 10000);
};
