import { getCapabilities, resetCapabilities, searchIndexer, totalOf } from './indexer-client';
import { getJson, postJson } from '../shims/services';

jest.mock('../shims/services', () => ({ getJson: jest.fn(), postJson: jest.fn() }));

describe('indexer client', () => {
  beforeEach(() => {
    resetCapabilities();
    jest.resetAllMocks();
  });

  it('reports what the server found', async () => {
    (getJson as jest.Mock).mockResolvedValue({ sca: true, 'fim-files': false });
    expect(await getCapabilities()).toEqual({ sca: true, 'fim-files': false });
  });

  it('reads any failure as "nothing there", even a synchronous one', async () => {
    (getJson as jest.Mock).mockImplementation(() => {
      throw new Error('no core');
    });
    expect(await getCapabilities()).toEqual({ sca: false, 'fim-files': false });
    resetCapabilities();
    (getJson as jest.Mock).mockRejectedValue(new Error('404'));
    expect(await getCapabilities()).toEqual({ sca: false, 'fim-files': false });
  });

  it('asks once', async () => {
    (getJson as jest.Mock).mockResolvedValue({ sca: true });
    await getCapabilities();
    await getCapabilities();
    expect(getJson).toHaveBeenCalledTimes(1);
  });

  it('sends the target and the body, never an index', async () => {
    (postJson as jest.Mock).mockResolvedValue({ hits: { total: { value: 3 }, hits: [] } });
    const response = await searchIndexer('sca', { size: 0 });
    expect(JSON.parse((postJson as jest.Mock).mock.calls[0][1].body)).toEqual({
      target: 'sca',
      body: { size: 0 },
    });
    expect(totalOf(response)).toBe(3);
    expect(totalOf({ hits: { total: 7, hits: [] } })).toBe(7);
  });
});
