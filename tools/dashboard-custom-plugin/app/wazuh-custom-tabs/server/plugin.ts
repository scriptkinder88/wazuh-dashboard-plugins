import type { CoreSetup, Plugin } from 'opensearch-dashboards/server';
import { registerIndexerRoutes } from './routes/indexer';

export class WazuhCustomTabsServerPlugin implements Plugin {
  public setup(core: CoreSetup) {
    registerIndexerRoutes(core.http.createRouter());
    return {};
  }

  public start() {
    return {};
  }

  public stop() {}
}
