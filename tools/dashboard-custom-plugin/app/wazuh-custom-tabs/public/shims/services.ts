/*
 * The few OpenSearch Dashboards services the moved tabs use. They replace the wazuh plugin's
 * kibana-services, so this plugin does not import anything from it.
 */
import type { CoreStart } from 'opensearch-dashboards/public';

let core: CoreStart | undefined;

export const setCore = (value: CoreStart) => {
  core = value;
};

const need = (): CoreStart => {
  if (!core) throw new Error('wazuhCustomTabs: core is not started');
  return core;
};

export const getCore = () => need();
export const getHttp = () => need().http;
export const getToasts = () => need().notifications.toasts;

/**
 * POST with the browser's fetch, not core.http. With the security plugin installed, core.http treats
 * every 401 as "session expired" and reloads the page; here a 401 only means "no Wazuh API token yet"
 * and the caller logs in to the API and tries again. Same CSRF header and cookies as core.http.
 * Errors have the shape core.http uses: { res: { status }, body, message }.
 */
export const postJson = async (path: string, options: { body?: string } = {}): Promise<any> => {
  const url = need().http.basePath.prepend(path);
  const response = await fetch(url, {
    method: 'POST',
    credentials: 'same-origin',
    headers: { 'content-type': 'application/json', 'osd-xsrf': 'osd-fetch' },
    body: options.body,
  });
  const text = await response.text();
  let parsed: any = text;
  try {
    parsed = text ? JSON.parse(text) : {};
  } catch {
    // not JSON: keep the raw text
  }
  if (!response.ok) {
    throw Object.assign(new Error(parsed?.message || response.statusText), {
      res: { status: response.status },
      body: typeof parsed === 'object' ? parsed : { message: String(parsed) },
    });
  }
  return parsed;
};

/** GET with the browser's fetch, for the same reason as postJson. */
export const getJson = async (path: string): Promise<any> => {
  const url = need().http.basePath.prepend(path);
  const response = await fetch(url, {
    method: 'GET',
    credentials: 'same-origin',
    headers: { 'osd-xsrf': 'osd-fetch' },
  });
  const text = await response.text();
  let parsed: any = text;
  try {
    parsed = text ? JSON.parse(text) : {};
  } catch {
    // not JSON: keep the raw text
  }
  if (!response.ok) {
    throw Object.assign(new Error(parsed?.message || response.statusText), {
      res: { status: response.status },
      body: typeof parsed === 'object' ? parsed : { message: String(parsed) },
    });
  }
  return parsed;
};

/** POST that answers a file (the report PDF): the bytes and the headers of the answer. */
export const postForFile = async (
  path: string,
  options: { body?: string } = {},
): Promise<{ blob: Blob; headers: Headers }> => {
  const url = need().http.basePath.prepend(path);
  const response = await fetch(url, {
    method: 'POST',
    credentials: 'same-origin',
    headers: { 'content-type': 'application/json', 'osd-xsrf': 'osd-fetch' },
    body: options.body,
  });
  if (!response.ok) {
    let message = response.statusText;
    try {
      message = (await response.json())?.message || message;
    } catch {
      // not JSON
    }
    throw Object.assign(new Error(message), { res: { status: response.status } });
  }
  return { blob: await response.blob(), headers: response.headers };
};
