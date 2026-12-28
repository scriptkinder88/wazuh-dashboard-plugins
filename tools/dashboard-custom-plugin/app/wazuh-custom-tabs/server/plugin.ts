import type { CoreSetup, Logger, Plugin, PluginInitializerContext } from 'opensearch-dashboards/server';
import { registerIndexerRoutes } from './routes/indexer';
import { registerScaReportRoute } from './routes/sca-report';
import { registerCiscatReportRoute } from './routes/ciscat-report';

export class WazuhCustomTabsServerPlugin implements Plugin {
  private readonly logger: Logger;

  constructor(initializerContext: PluginInitializerContext) {
    this.logger = initializerContext.logger.get();
  }

  public setup(core: CoreSetup) {
    const router = core.http.createRouter();
    registerIndexerRoutes(router);
    registerScaReportRoute(router, this.logger);
    registerCiscatReportRoute(router, this.logger);
    return {};
  }

  public start() {
    return {};
  }

  public stop() {}
}
