import React from 'react';
import { render, screen } from '@testing-library/react';

const mockPost = jest.fn();
const mockGet = jest.fn();
const mockAddSuccess = jest.fn();
const mockAddDanger = jest.fn();
jest.mock('./services', () => ({
  getHttp: () => ({ get: mockGet }),
  postJson: (...args: any[]) => mockPost(...args),
  getToasts: () => ({ addSuccess: mockAddSuccess, addDanger: mockAddDanger }),
}));

import { WzRequest, resetLoginState } from './wz-request';
import { ResourcesHandler } from './lists-handler';
import { ReportingService } from './reporting';
import { WzButtonPermissions } from './permissions-button';

const requestCalls = () => mockPost.mock.calls.filter(c => c[0] === '/api/request');
const setCookie = (value?: string) => {
  document.cookie = `currentApi=; expires=Thu, 01 Jan 1970 00:00:00 GMT; path=/`;
  if (value) document.cookie = `currentApi=${value}; path=/`;
};

beforeEach(() => {
  jest.clearAllMocks();
  resetLoginState();
  setCookie();
});

describe('WzRequest.apiReq', () => {
  it('posts { method, path, body, id } to /api/request with the API of the cookie', async () => {
    setCookie(encodeURIComponent(JSON.stringify({ id: 'api-1', extra: 1 })));
    mockPost.mockResolvedValue({ data: { affected_items: [1] } });
    const res = await WzRequest.apiReq('GET', '/groups', { params: { limit: 5 } });
    expect(requestCalls()).toHaveLength(1);
    const [url, opts] = requestCalls()[0];
    expect(url).toBe('/api/request');
    expect(JSON.parse(opts.body)).toEqual({
      method: 'GET',
      path: '/groups',
      body: { params: { limit: 5 } },
      id: 'api-1',
    });
    // same shape as the wazuh plugin: the response body is in .data
    expect(res.data.data.affected_items).toEqual([1]);
    expect(mockGet).not.toHaveBeenCalled();
  });

  it('without the cookie takes the first configured API from /hosts/apis', async () => {
    mockGet.mockResolvedValue([{ id: 'default' }, { id: 'other' }]);
    mockPost.mockResolvedValue({ data: {} });
    await WzRequest.apiReq('GET', '/agents', {});
    expect(mockGet).toHaveBeenCalledWith('/hosts/apis');
    expect(JSON.parse(requestCalls()[0][1].body).id).toBe('default');
  });

  it('says so when no API is configured', async () => {
    mockGet.mockResolvedValue([]);
    await expect(WzRequest.apiReq('GET', '/agents', {})).rejects.toThrow(/No Wazuh API/);
    expect(mockPost).not.toHaveBeenCalled();
  });

  it('turns failed items of the API into an error', async () => {
    setCookie(encodeURIComponent(JSON.stringify({ id: 'a' })));
    mockPost.mockResolvedValue({
      message: 'No changes',
      data: { total_failed_items: 1, failed_items: [{ error: { code: 1234, message: 'denied' } }] },
    });
    await expect(WzRequest.apiReq('PUT', '/x', {})).rejects.toThrow(/\(1234\) - denied/);
  });

  it('uses the message of an HTTP error', async () => {
    setCookie(encodeURIComponent(JSON.stringify({ id: 'a' })));
    mockPost.mockRejectedValue({ body: { message: 'Forbidden' } });
    await expect(WzRequest.apiReq('GET', '/x', {})).rejects.toThrow('Forbidden');
  });

  it('logs in to the API before the first request, once per page load', async () => {
    setCookie(encodeURIComponent(JSON.stringify({ id: 'api-9' })));
    mockPost
      .mockResolvedValueOnce({}) // /api/login
      .mockResolvedValue({ data: { affected_items: [] } });
    await WzRequest.apiReq('GET', '/groups', {});
    await WzRequest.apiReq('GET', '/agents', {});
    expect(mockPost.mock.calls.map(c => c[0])).toEqual(['/api/login', '/api/request', '/api/request']);
    expect(JSON.parse(mockPost.mock.calls[0][1].body)).toEqual({ idHost: 'api-9', force: false });
  });

  it('gets a new token and retries once when the request answers 401 (expired token)', async () => {
    setCookie(encodeURIComponent(JSON.stringify({ id: 'api-9' })));
    mockPost
      .mockResolvedValueOnce({}) // /api/login
      .mockRejectedValueOnce({ res: { status: 401 } })
      .mockResolvedValueOnce({}) // /api/login again
      .mockResolvedValueOnce({ data: { affected_items: [] } });
    const res = await WzRequest.apiReq('GET', '/groups', {});
    expect(mockPost.mock.calls.map(c => c[0])).toEqual([
      '/api/login', '/api/request', '/api/login', '/api/request',
    ]);
    expect(res.data.data.affected_items).toEqual([]);
  });

  it('does not loop: a second 401 after the new login is an error', async () => {
    setCookie(encodeURIComponent(JSON.stringify({ id: 'api-9' })));
    mockPost
      .mockResolvedValueOnce({})
      .mockRejectedValueOnce({ res: { status: 401 } })
      .mockResolvedValueOnce({})
      .mockRejectedValueOnce({ res: { status: 401 }, message: 'Unauthorized' });
    await expect(WzRequest.apiReq('GET', '/groups', {})).rejects.toThrow('Unauthorized');
    expect(mockPost).toHaveBeenCalledTimes(4);
  });

  it('a failed login does not stop the request, which reports the real reason', async () => {
    setCookie(encodeURIComponent(JSON.stringify({ id: 'api-9' })));
    mockPost
      .mockRejectedValueOnce({ body: { message: 'API down' } }) // /api/login
      .mockResolvedValueOnce({ data: { affected_items: [7] } });
    const res = await WzRequest.apiReq('GET', '/groups', {});
    expect(res.data.data.affected_items).toEqual([7]);
  });

  it('refuses a call without method or path', async () => {
    await expect(WzRequest.apiReq('', '/x', {})).rejects.toThrow('Missing parameters');
  });
});

describe('ResourcesHandler("lists")', () => {
  beforeEach(() => {
    setCookie(encodeURIComponent(JSON.stringify({ id: 'a' })));
    mockPost.mockResolvedValue('raw content'); // a raw file comes back as text
  });
  const sent = () => JSON.parse(requestCalls()[0][1].body);

  it('reads a list file raw', async () => {
    const content = await new ResourcesHandler('lists').getFileContent('ciscat-status');
    expect(sent()).toMatchObject({
      method: 'GET',
      path: '/lists/files/ciscat-status',
      body: { params: { raw: true } },
    });
    expect(content).toBe('raw content');
  });

  it('writes a list file as raw text with overwrite', async () => {
    await new ResourcesHandler('lists').updateFile('ciscat-status', 'k:v', true);
    expect(sent()).toMatchObject({
      method: 'PUT',
      path: '/lists/files/ciscat-status',
      body: { params: { overwrite: true }, body: 'k:v', origin: 'raw' },
    });
  });
});

describe('ReportingService (exclusions PDF)', () => {
  it('reports success with the file name', async () => {
    mockPost.mockResolvedValue({ filename: 'r.pdf' });
    expect(await new ReportingService().startCiscatExclusionsReport()).toBe(true);
    expect(mockPost.mock.calls[0][0]).toBe('/reports/ciscat/exclusions');
    expect(mockAddSuccess).toHaveBeenCalledWith(expect.objectContaining({ text: 'File: r.pdf' }));
  });

  it('explains that the standard wazuh plugin has no such report (404)', async () => {
    mockPost.mockRejectedValue({ res: { status: 404 } });
    expect(await new ReportingService().startCiscatExclusionsReport()).toBe(false);
    expect(mockAddDanger).toHaveBeenCalledWith(
      expect.objectContaining({ text: expect.stringContaining('standard wazuh plugin') }),
    );
  });
});

describe('WzButtonPermissions', () => {
  it('renders an enabled button and keeps onClick', () => {
    const onClick = jest.fn();
    render(
      <WzButtonPermissions permissions={[{ action: 'x', resource: 'y' }]} onClick={onClick}>
        Save
      </WzButtonPermissions>,
    );
    const button = screen.getByRole('button', { name: 'Save' });
    expect((button as HTMLButtonElement).disabled).toBe(false);
    button.click();
    expect(onClick).toHaveBeenCalled();
  });

  it('honours isDisabled', () => {
    render(<WzButtonPermissions isDisabled>Go</WzButtonPermissions>);
    expect((screen.getByRole('button', { name: 'Go' }) as HTMLButtonElement).disabled).toBe(true);
  });
});
