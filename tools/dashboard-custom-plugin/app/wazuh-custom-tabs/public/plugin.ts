import type { AppMountParameters, CoreSetup, CoreStart, Plugin } from 'opensearch-dashboards/public';
import { setCore } from './shims/services';

// Same group the Wazuh menu uses for endpoint tools; a separate id keeps this plugin standalone.
const CATEGORY = {
  id: 'wz-category-custom-tabs',
  label: 'Advanced tools',
  order: 900,
  euiIconType: 'wrench',
};

export class WazuhCustomTabsPlugin implements Plugin {
  public setup(core: CoreSetup) {
    core.application.register({
      id: 'wazuh-custom-tabs',
      title: 'CIS-CAT and FIM management',
      order: 9000,
      category: CATEGORY,
      mount: async (params: AppMountParameters) => {
        const [coreStart] = await core.getStartServices();
        setCore(coreStart);
        const { renderApp } = await import('./application');
        return renderApp(params);
      },
    });
    return {};
  }

  public start(core: CoreStart) {
    setCore(core);
    return {};
  }

  public stop() {}
}
