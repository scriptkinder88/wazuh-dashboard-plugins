import React from 'react';
import {
  EuiAccordion,
  EuiFlexGroup,
  EuiFlexItem,
  EuiIcon,
  EuiInMemoryTable,
  EuiLoadingSpinner,
  EuiSpacer,
  EuiSteps,
  EuiText,
} from '@elastic/eui';
import { SelectableAgent } from '../common/agent-select-table';
import { ErrorAgent } from './lib/groups-api';

export enum RESULT_TYPE {
  SUCCESS = 'success',
  ERROR = 'error',
}

export type GroupResult = {
  group: string;
  result: RESULT_TYPE;
  successAgents?: string[];
  errorMessage?: string;
  totalErrorAgents?: number;
  errorAgents?: ErrorAgent[];
};

const agentsTable = (agents: SelectableAgent[]) => (
  <EuiInMemoryTable
    items={agents}
    tableLayout='auto'
    columns={[
      { field: 'id', name: 'Id', sortable: true },
      { field: 'name', name: 'Name', sortable: true },
    ]}
    pagination
    sorting={{ sort: { field: 'id', direction: 'asc' } }}
  />
);

const errorsTable = (errors: ErrorAgent[] = []) => (
  <EuiInMemoryTable
    items={errors}
    tableLayout='auto'
    columns={[
      { field: 'error.code', name: 'Code', sortable: true, width: '100px' },
      { field: 'error.message', name: 'Error', sortable: true },
      { field: 'error.remediation', name: 'Remediation', sortable: true },
      { field: 'id', name: 'Agent IDs', render: (ids: string[]) => ids.join(', ') },
    ]}
    pagination
  />
);

const status = (options: { isLoading?: boolean; ok?: boolean; text: string }) => (
  <EuiFlexGroup alignItems='center' responsive={false} wrap={false} gutterSize='s'>
    <EuiFlexItem grow={false}>
      {options.isLoading ? (
        <EuiLoadingSpinner size='m' />
      ) : (
        <EuiIcon type={options.ok ? 'check' : 'alert'} color={options.ok ? 'success' : 'danger'} />
      )}
    </EuiFlexItem>
    <EuiFlexItem grow={false}>
      <EuiText color={options.ok === false ? 'danger' : undefined}>{options.text}</EuiText>
    </EuiFlexItem>
  </EuiFlexGroup>
);

export const GroupResults = ({
  mode,
  agents,
  groups,
  results,
  running,
}: {
  mode: 'add' | 'remove';
  agents: SelectableAgent[];
  groups: string[];
  results: GroupResult[];
  running: boolean;
}) => (
  <EuiSteps
    data-test-subj='edit-groups-results'
    steps={[
      {
        title: mode === 'add' ? 'Add groups' : 'Remove groups',
        status: running ? 'loading' : results.some(r => r.result === RESULT_TYPE.ERROR) ? 'danger' : 'complete',
        children: (
          <EuiFlexGroup direction='column'>
            {groups.map(group => {
              const found = results.find(r => r.group === group);
              if (!found) {
                return (
                  <EuiFlexItem key={group}>{status({ isLoading: true, text: group })}</EuiFlexItem>
                );
              }
              if (found.result === RESULT_TYPE.SUCCESS) {
                return (
                  <EuiFlexItem key={group} data-test-subj={`edit-groups-ok-${group}`}>
                    <EuiAccordion
                      id={`${group}-ok`}
                      arrowDisplay='none'
                      paddingSize='m'
                      buttonContent={status({ ok: true, text: `${group} (${found.successAgents?.length ?? agents.length})` })}
                    >
                      {agentsTable(agents.filter(a => (found.successAgents || []).includes(a.id)))}
                    </EuiAccordion>
                  </EuiFlexItem>
                );
              }
              return (
                <EuiFlexItem key={group} data-test-subj={`edit-groups-failed-${group}`}>
                  <EuiAccordion
                    id={`${group}-err`}
                    arrowDisplay='none'
                    paddingSize='m'
                    initialIsOpen
                    buttonContent={status({ ok: false, text: group })}
                  >
                    <EuiText size='s' color='danger'>{found.errorMessage}</EuiText>
                    <EuiSpacer size='s' />
                    <EuiAccordion
                      id={`${group}-failed`}
                      arrowDisplay='none'
                      paddingSize='m'
                      initialIsOpen
                      buttonContent={status({ ok: false, text: `Failed agents (${found.totalErrorAgents ?? 0})` })}
                    >
                      {errorsTable(found.errorAgents)}
                    </EuiAccordion>
                    {found.successAgents?.length ? (
                      <>
                        <EuiSpacer size='s' />
                        <EuiAccordion
                          id={`${group}-succeeded`}
                          arrowDisplay='none'
                          paddingSize='m'
                          buttonContent={status({ ok: true, text: `Success agents (${found.successAgents.length})` })}
                        >
                          {agentsTable(agents.filter(a => found.successAgents!.includes(a.id)))}
                        </EuiAccordion>
                      </>
                    ) : null}
                  </EuiAccordion>
                </EuiFlexItem>
              );
            })}
          </EuiFlexGroup>
        ),
      },
    ]}
  />
);
