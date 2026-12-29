/*
 * The servers that are in the group chosen for a benchmark, next to the exclusions: what an exclusion
 * of that benchmark will reach. Read from the Wazuh API when the group changes.
 */
import React, { useEffect, useState } from 'react';
import {
  EuiAccordion,
  EuiBasicTable,
  EuiBasicTableColumn,
  EuiCallOut,
  EuiHealth,
  EuiLoadingSpinner,
  EuiText,
} from '@elastic/eui';
import { fetchGroupAgents, GroupAgent } from './lib/lists-api';
import { messages } from './messages';

const STATUS_COLOR: Record<string, string> = {
  active: 'success',
  disconnected: 'danger',
  never_connected: 'subdued',
  pending: 'warning',
};

const columns = (): Array<EuiBasicTableColumn<GroupAgent>> => [
  { field: 'name', name: messages.groupAgentName(), truncateText: true },
  { field: 'id', name: messages.groupAgentId(), width: '80px' },
  {
    field: 'status',
    name: messages.groupAgentStatus(),
    width: '160px',
    render: (status?: string) => (
      <EuiHealth color={STATUS_COLOR[status || ''] || 'subdued'}>
        {String(status || '-').replace(/_/g, ' ')}
      </EuiHealth>
    ),
  },
  {
    name: messages.groupAgentOs(),
    render: (agent: GroupAgent) => agent.os?.name || agent.os?.platform || '-',
  },
];

export const GroupAgents = ({ group }: { group: string }) => {
  const [agents, setAgents] = useState<GroupAgent[]>();
  const [error, setError] = useState('');

  useEffect(() => {
    setAgents(undefined);
    setError('');
    if (!group) return;
    let live = true;
    fetchGroupAgents(group)
      .then(list => live && setAgents(list))
      .catch(e => live && setError((e as Error)?.message || String(e)));
    return () => {
      live = false;
    };
  }, [group]);

  if (!group) return null;
  if (error) {
    const missing = /does not exist|not found/i.test(error);
    return (
      <div data-test-subj='ciscat-group-agents-error'>
        <EuiCallOut
          size='s'
          color={missing ? 'primary' : 'warning'}
          iconType={missing ? 'iInCircle' : 'alert'}
          title={missing ? messages.groupAgentsMissing(group) : messages.groupAgentsError(error)}
        />
      </div>
    );
  }
  return (
    <EuiAccordion
      id={`ciscat-group-agents-${group}`}
      data-test-subj='ciscat-group-agents'
      buttonContent={
        agents ? messages.groupAgentsTitle(agents.length) : <EuiLoadingSpinner size='m' />
      }
      paddingSize='s'
    >
      <EuiText size='xs' color='subdued'>
        {messages.groupAgentsNote()}
      </EuiText>
      {agents && !agents.length ? (
        <EuiText size='s'>{messages.groupAgentsEmpty()}</EuiText>
      ) : (
        // a group can hold hundreds of servers: the list scrolls inside its own box
        <div style={{ maxHeight: 260, overflowY: 'auto' }} data-test-subj='ciscat-group-agents-list'>
          <EuiBasicTable<GroupAgent>
            items={agents || []}
            columns={columns()}
            rowProps={agent => ({ 'data-test-subj': `ciscat-group-agent-${agent.id}` })}
            tableLayout='auto'
          />
        </div>
      )}
    </EuiAccordion>
  );
};
