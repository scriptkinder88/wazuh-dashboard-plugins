import { registerIndexerRoutes } from './indexer';

const setup = (client: any) => {
  const routes: Record<string, any> = {};
  const router: any = {
    get: (cfg: any, handler: any) => (routes[`GET ${cfg.path}`] = handler),
    post: (cfg: any, handler: any) => (routes[`POST ${cfg.path}`] = handler),
  };
  registerIndexerRoutes(router);
  const context: any = { core: { opensearch: { client: { asCurrentUser: client } } } };
  const response: any = {
    ok: jest.fn(x => ({ ok: x })),
    badRequest: jest.fn(x => ({ bad: x })),
    customError: jest.fn(x => ({ err: x })),
  };
  return { routes, context, response };
};

describe('indexer routes', () => {
  it('reports which indices have documents and survives a failing count', async () => {
    const count = jest
      .fn()
      .mockResolvedValueOnce({ body: { count: 3 } })
      .mockRejectedValueOnce(new Error('missing'));
    const { routes, context, response } = setup({ count });
    await routes['GET /api/wazuh-custom-tabs/indexer/capabilities'](context, {}, response);
    expect(response.ok).toHaveBeenCalledWith({ body: { sca: true, 'fim-files': false } });
  });

  it('refuses an unknown target without touching the indexer', async () => {
    const search = jest.fn();
    const { routes, context, response } = setup({ search });
    await routes['POST /api/wazuh-custom-tabs/indexer/search'](
      context,
      { body: { target: 'wazuh-alerts-*', body: {} } },
      response,
    );
    expect(response.badRequest).toHaveBeenCalled();
    expect(search).not.toHaveBeenCalled();
  });

  it('refuses a query that the guard rejects', async () => {
    const search = jest.fn();
    const { routes, context, response } = setup({ search });
    await routes['POST /api/wazuh-custom-tabs/indexer/search'](
      context,
      { body: { target: 'sca', body: { script_fields: { x: {} } } } },
      response,
    );
    expect(response.badRequest).toHaveBeenCalled();
    expect(search).not.toHaveBeenCalled();
  });

  it('runs an allowed search on the index of the target', async () => {
    const search = jest.fn().mockResolvedValue({ body: { hits: { total: 1 } } });
    const { routes, context, response } = setup({ search });
    await routes['POST /api/wazuh-custom-tabs/indexer/search'](
      context,
      { body: { target: 'sca', body: { size: 1, query: { match_all: {} } } } },
      response,
    );
    expect(search.mock.calls[0][0].index).toBe('wazuh-states-sca*');
    expect(response.ok).toHaveBeenCalledWith({ body: { hits: { total: 1 } } });
  });

  it('keeps the indexer message out of the answer and maps 403', async () => {
    const search = jest
      .fn()
      .mockRejectedValueOnce({ meta: { statusCode: 403 }, message: 'secret query text' })
      .mockRejectedValueOnce(new Error('boom'));
    const { routes, context, response } = setup({ search });
    const call = () =>
      routes['POST /api/wazuh-custom-tabs/indexer/search'](
        context,
        { body: { target: 'sca', body: { size: 1 } } },
        response,
      );
    await call();
    await call();
    expect(response.customError.mock.calls[0][0]).toEqual({
      statusCode: 403,
      body: { message: 'Not allowed to read this index' },
    });
    expect(response.customError.mock.calls[1][0]).toEqual({
      statusCode: 500,
      body: { message: 'The search failed' },
    });
  });
});
