import { TextDecoder, TextEncoder } from 'util';

Object.assign(global, { TextEncoder, TextDecoder });

const mockApiReq = jest.fn();
const mockGetFileContent = jest.fn();
const mockUpdateFile = jest.fn();

jest.mock('../shims/wz-request', () => ({ WzRequest: { apiReq: (...a: any[]) => mockApiReq(...a) } }));
jest.mock('../shims/lists-handler', () => ({
  ResourcesHandler: class {
    getFileContent = (...a: any[]) => mockGetFileContent(...a);
    updateFile = (...a: any[]) => mockUpdateFile(...a);
  },
}));

import { ConcurrentChangeError, existingLists, readList, writeList } from './list-files';

beforeEach(() => {
  mockApiReq.mockReset();
  mockGetFileContent.mockReset();
  mockUpdateFile.mockReset();
});

describe('list files', () => {
  it('lists only names from /lists/files', async () => {
    mockApiReq.mockResolvedValue({ data: { data: { affected_items: [{ filename: 'ciscat-a' }, {}] } } });
    const names = await existingLists('ciscat-');
    expect(mockApiReq).toHaveBeenCalledWith('GET', '/lists/files', {
      params: { search: 'ciscat-', limit: 500 },
    });
    expect([...names]).toEqual(['ciscat-a', '']);
  });

  it('returns an empty list when the file does not exist and does not read it', async () => {
    const list = await readList('ciscat-x', new Set());
    expect(list).toEqual({ records: {}, errors: [], raw: '', exists: false });
    expect(mockGetFileContent).not.toHaveBeenCalled();
  });

  it('reads and parses an existing list, keeping the raw text', async () => {
    mockGetFileContent.mockResolvedValue('');
    const list = await readList('ciscat-x', new Set(['ciscat-x']));
    expect(list.exists).toBe(true);
    expect(list.raw).toBe('');
  });

  it('writes with overwrite and a placeholder when the list is empty', async () => {
    mockUpdateFile.mockResolvedValue({});
    await writeList('ciscat-x', {});
    expect(mockUpdateFile).toHaveBeenCalledTimes(1);
    expect(mockUpdateFile.mock.calls[0][0]).toBe('ciscat-x');
    expect(mockUpdateFile.mock.calls[0][1]).toContain('_empty');
    expect(mockUpdateFile.mock.calls[0][2]).toBe(true);
  });

  it('refuses to write when the file changed since it was read', async () => {
    mockApiReq.mockResolvedValue({ data: { data: { affected_items: [{ filename: 'ciscat-x' }] } } });
    mockGetFileContent.mockResolvedValue('someone-else:{}');
    await expect(writeList('ciscat-x', { a: { v: 1 } }, 'old')).rejects.toBeInstanceOf(
      ConcurrentChangeError,
    );
    expect(mockUpdateFile).not.toHaveBeenCalled();
  });

  it('writes when the file is unchanged', async () => {
    mockApiReq.mockResolvedValue({ data: { data: { affected_items: [{ filename: 'ciscat-x' }] } } });
    mockGetFileContent.mockResolvedValue('same');
    await writeList('ciscat-x', { a: { v: 1 } }, 'same');
    expect(mockUpdateFile).toHaveBeenCalledTimes(1);
  });
});
