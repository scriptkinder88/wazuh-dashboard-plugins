import React, { useState } from 'react';
import ReactDOM from 'react-dom';
import type { AppMountParameters } from 'opensearch-dashboards/public';
import {
  EuiPage,
  EuiPageBody,
  EuiPageContent,
  EuiTab,
  EuiTabs,
  EuiSpacer,
  EuiTitle,
} from '@elastic/eui';
import { CiscatManagement } from './components/ciscat';
import { FimManagement } from './components/fim-manager';
import { ScaViewer } from './components/sca-viewer';
import { ScaReport } from './components/sca-report';
import { AgentGroups } from './components/agent-groups';

const TABS = [
  { id: 'ciscat', name: 'CIS-CAT management', render: () => <CiscatManagement /> },
  { id: 'fim', name: 'FIM rules', render: () => <FimManagement /> },
  { id: 'sca', name: 'SCA checks', render: () => <ScaViewer /> },
  { id: 'sca-report', name: 'SCA report (PDF)', render: () => <ScaReport /> },
  { id: 'groups', name: 'Agent groups', render: () => <AgentGroups /> },
];

const App = () => {
  const [selected, setSelected] = useState(TABS[0].id);
  const tab = TABS.find(t => t.id === selected) || TABS[0];
  return (
    <EuiPage>
      <EuiPageBody>
        <EuiTitle size='m'>
          <h1>Advanced tools</h1>
        </EuiTitle>
        <EuiTabs>
          {TABS.map(t => (
            <EuiTab key={t.id} isSelected={t.id === selected} onClick={() => setSelected(t.id)}>
              {t.name}
            </EuiTab>
          ))}
        </EuiTabs>
        <EuiSpacer size='m' />
        <EuiPageContent>{tab.render()}</EuiPageContent>
      </EuiPageBody>
    </EuiPage>
  );
};

export const renderApp = ({ element }: AppMountParameters) => {
  ReactDOM.render(<App />, element);
  return () => ReactDOM.unmountComponentAtNode(element);
};
