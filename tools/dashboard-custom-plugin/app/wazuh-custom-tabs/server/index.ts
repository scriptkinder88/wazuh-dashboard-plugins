import type { PluginInitializerContext } from 'opensearch-dashboards/server';
import { WazuhCustomTabsServerPlugin } from './plugin';

export function plugin(initializerContext: PluginInitializerContext) {
  return new WazuhCustomTabsServerPlugin(initializerContext);
}
