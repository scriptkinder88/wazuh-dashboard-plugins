const mockPostForFile = jest.fn();
const mockAddSuccess = jest.fn();
const mockAddDanger = jest.fn();
const mockDownload = jest.fn();
jest.mock('./services', () => ({
  postForFile: (...args: any[]) => mockPostForFile(...args),
  getToasts: () => ({ addSuccess: mockAddSuccess, addDanger: mockAddDanger }),
}));
jest.mock('./wz-request', () => ({ prepareApi: jest.fn(async () => 'default') }));
jest.mock('../components/sca-report/lib/sca-report-api', () => ({
  downloadBlob: (...args: any[]) => mockDownload(...args),
}));

import { ReportingService } from './reporting';

describe('ReportingService (exclusions PDF)', () => {
  beforeEach(() => jest.clearAllMocks());

  it("asks this app's route with the API and the time zone, then downloads the file", async () => {
    const blob = new Blob(['%PDF-']);
    mockPostForFile.mockResolvedValue({ blob, headers: new Headers() });
    expect(await new ReportingService().startCiscatExclusionsReport()).toBe(true);
    const [path, options] = mockPostForFile.mock.calls[0];
    expect(path).toBe('/api/wazuh-custom-tabs/reports/ciscat-exclusions');
    expect(JSON.parse(options.body)).toEqual({
      apiId: 'default',
      browserTimezone: expect.any(String),
    });
    expect(mockDownload).toHaveBeenCalledWith(blob, expect.stringMatching(/^ciscat-exclusions-\d{12}\.pdf$/));
    expect(mockAddSuccess).toHaveBeenCalledWith(expect.objectContaining({ title: 'Report created' }));
  });

  it('shows the message of the server when the register cannot be made', async () => {
    mockPostForFile.mockRejectedValue(new Error('This Wazuh version has no CDB lists API'));
    expect(await new ReportingService().startCiscatExclusionsReport()).toBe(false);
    expect(mockDownload).not.toHaveBeenCalled();
    expect(mockAddDanger).toHaveBeenCalledWith(
      expect.objectContaining({ text: expect.stringContaining('no CDB lists API') }),
    );
  });
});
