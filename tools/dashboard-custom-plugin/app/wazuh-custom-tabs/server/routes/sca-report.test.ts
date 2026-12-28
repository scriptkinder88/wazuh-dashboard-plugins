import { ALERTS_PATTERN, pickSource } from './sca-report';

const context = (count: any, fail = false) =>
  ({
    core: {
      opensearch: {
        client: {
          asCurrentUser: {
            count: jest.fn(async () => {
              if (fail) throw new Error('no such index');
              return count;
            }),
            search: jest.fn(),
          },
        },
      },
    },
  } as any);

describe('SCA report data source', () => {
  it('reads the states index when it has documents', async () => {
    expect((await pickSource(context({ body: { count: 12 } }))).label).toBe('wazuh-states-sca*');
  });

  it('reads the alerts index when the states index is empty or missing', async () => {
    expect((await pickSource(context({ body: { count: 0 } }))).label).toBe(ALERTS_PATTERN);
    expect((await pickSource(context({}, true))).label).toBe(ALERTS_PATTERN);
  });
});
