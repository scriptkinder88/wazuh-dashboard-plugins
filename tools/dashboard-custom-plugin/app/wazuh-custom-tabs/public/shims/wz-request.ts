/*
 * Wazuh Server API calls through the wazuh plugin's documented route, POST /api/request with
 * { method, path, body, id }. Same contract as WzRequest.apiReq of the wazuh plugin, which is the
 * only thing this plugin needs from it.
 */
import { getHttp, postJson } from './services';

const readCurrentApiId = (): string | undefined => {
  const match = document.cookie.match(/(?:^|;\s*)currentApi=([^;]*)/);
  if (!match) return undefined;
  try {
    return JSON.parse(decodeURIComponent(match[1])).id;
  } catch {
    return undefined;
  }
};

/** The API selected in the Wazuh app; before one was picked, the first configured host. */
const currentApiId = async (): Promise<string> => {
  const fromCookie = readCurrentApiId();
  if (fromCookie) return fromCookie;
  const hosts: any = await getHttp().get('/hosts/apis');
  const first = Array.isArray(hosts) ? hosts[0] : undefined;
  if (!first?.id) {
    throw new Error('No Wazuh API is configured: open the Wazuh app once and select one');
  }
  return first.id;
};

const messageOf = (error: any): string =>
  error?.body?.message || error?.message || 'Unexpected error';

const statusOf = (error: any): number | undefined =>
  error?.res?.status ?? error?.response?.status ?? error?.body?.statusCode;

/**
 * The text shown for a failed call. A refusal for lack of a role right (the Wazuh API answers 403
 * "Permission denied: ...") is said as such: the standard wazuh plugin returns it as a generic error.
 */
export const describeError = (error: any): string => {
  const message = messageOf(error);
  const denied = statusOf(error) === 403 || /permission denied|not allowed/i.test(message);
  return denied && !/^permission denied/i.test(message) ? `Permission denied: ${message}` : message;
};

/**
 * Same call the Wazuh app makes to get its API token: the server answers with the wz-token cookie.
 * Needed when this app is opened before any Wazuh app (no token yet): /api/request answers 401.
 */
const login = async (id: string) => {
  await postJson('/api/login', { body: JSON.stringify({ idHost: id, force: false }) });
};

// One login per API and page load, before the first request: the token cookie then exists and the
// first call does not answer 401. A token that expires later is still handled by the retry below.
const loggedIn = new Map<string, Promise<void>>();
const ensureLogin = (id: string): Promise<void> => {
  let pending = loggedIn.get(id);
  if (!pending) {
    pending = login(id).catch((error) => {
      loggedIn.delete(id); // try again with the next request
      throw error;
    });
    loggedIn.set(id, pending);
  }
  return pending;
};
/** For tests. */
export const resetLoginState = () => loggedIn.clear();

export class WzRequest {
  static async apiReq(
    method: string,
    path: string,
    body: any = {},
    options: { returnOriginalResponse?: boolean } = {},
  ): Promise<any> {
    if (!method || !path) throw new Error('Missing parameters');
    try {
      const id = await currentApiId();
      await ensureLogin(id).catch(() => undefined); // if this fails, the request itself reports why
      const send = () =>
        postJson('/api/request', { body: JSON.stringify({ method, path, body, id }) });
      let data: any;
      try {
        data = await send();
      } catch (error) {
        if (statusOf(error) !== 401) throw error;
        loggedIn.delete(id);
        await ensureLogin(id); // the token expired: get a new one and try once more
        data = await send();
      }
      const failed = data?.data?.total_failed_items || 0;
      // some callers (group changes) want the answer with its failed items, not an error
      if (failed && !options.returnOriginalResponse) {
        const item = (data.data.failed_items || [])[0] || {};
        const err = item.error || {};
        throw new Error(
          `${data.message || 'Unexpected error'} (${err.code}) - ${err.message}`,
        );
      }
      // same shape the wazuh plugin returns (an axios response): the body is in .data
      return { data };
    } catch (error) {
      throw new Error(describeError(error));
    }
  }
}

/** The API the requests go to, after logging in to it: for calls the server makes as this user. */
export const prepareApi = async (): Promise<string> => {
  const id = await currentApiId();
  await ensureLogin(id);
  return id;
};
