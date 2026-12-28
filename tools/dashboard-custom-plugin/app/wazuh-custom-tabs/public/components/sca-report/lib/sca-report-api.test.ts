import { requestScaReport } from './sca-report-api';
import { postForFile } from '../../../shims/services';

jest.mock('../../../shims/services', () => ({ postForFile: jest.fn() }));
jest.mock('../../../shims/wz-request', () => ({ prepareApi: jest.fn(async () => 'default') }));

describe('SCA report request', () => {
  beforeEach(() => jest.clearAllMocks());

  it('sends the servers once, the API and the detail option, and reads how many were included', async () => {
    (postForFile as jest.Mock).mockResolvedValue({
      blob: new Blob(['%PDF-']),
      headers: new Headers({ 'x-sca-report-agents': '2/3' }),
    });
    const result = await requestScaReport(['001', '002', '002', '003'], true);
    const [path, options] = (postForFile as jest.Mock).mock.calls[0];
    expect(path).toBe('/api/wazuh-custom-tabs/reports/sca');
    expect(JSON.parse(options.body)).toEqual({ agents: ['001', '002', '003'], apiId: 'default', details: true });
    expect(result.included).toBe(2);
    expect(result.asked).toBe(3);
    expect(result.filename).toMatch(/^sca-report-\d{12}\.pdf$/);
  });

  it('refuses an empty or too large selection before calling the server', async () => {
    await expect(requestScaReport([], false)).rejects.toThrow(/at least one/);
    const many = Array.from({ length: 501 }, (_, i) => String(1000 + i));
    await expect(requestScaReport(many, false)).rejects.toThrow(/at most 500/);
    expect(postForFile).not.toHaveBeenCalled();
  });

  it('passes the server error on', async () => {
    (postForFile as jest.Mock).mockRejectedValue(new Error('None of the selected agents can be read with your permissions'));
    await expect(requestScaReport(['001'], false)).rejects.toThrow(/permissions/);
  });
});
