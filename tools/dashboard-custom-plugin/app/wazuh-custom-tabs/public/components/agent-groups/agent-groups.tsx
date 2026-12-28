import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { EuiButton, EuiCallOut, EuiFlexGroup, EuiFlexItem, EuiSpacer, EuiText } from '@elastic/eui';
import { fetchAllAgents } from '../../services/wazuh-inventory';
import { AgentSelectTable, SelectableAgent } from '../common/agent-select-table';
import { EditGroupsModal } from './edit-groups-modal';

const errorText = (error: unknown) =>
  (error as any)?.body?.message || (error as Error)?.message || String(error);

export const AgentGroups = () => {
  const [agents, setAgents] = useState<SelectableAgent[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [modal, setModal] = useState<'add' | 'remove'>();

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const list = await fetchAllAgents<SelectableAgent>(['id', 'name', 'status', 'group']);
      setAgents(list);
      // an agent that is gone cannot stay selected
      setSelected(current => new Set([...current].filter(id => list.some(a => a.id === id))));
      setError('');
    } catch (e) {
      setError(errorText(e));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  const chosen = useMemo(() => agents.filter(a => selected.has(a.id)), [agents, selected]);

  return (
    <div data-test-subj='agent-groups'>
      <EuiText size='s' color='subdued'>
        Add the selected agents to groups, or remove them from groups. To add them to a group that does
        not exist yet, type its name in the selector: it is created first.
      </EuiText>
      <EuiSpacer size='m' />
      {error && (
        <>
          <EuiCallOut color='danger' iconType='alert' title='Could not read the agents'>
            {error}
          </EuiCallOut>
          <EuiSpacer size='m' />
        </>
      )}
      <EuiFlexGroup gutterSize='m' responsive={false}>
        <EuiFlexItem grow={false}>
          <EuiButton fill iconType='plusInCircle' isDisabled={!chosen.length} onClick={() => setModal('add')} data-test-subj='agent-groups-add'>
            Add to groups
          </EuiButton>
        </EuiFlexItem>
        <EuiFlexItem grow={false}>
          <EuiButton iconType='minusInCircle' isDisabled={!chosen.length} onClick={() => setModal('remove')} data-test-subj='agent-groups-remove'>
            Remove from groups
          </EuiButton>
        </EuiFlexItem>
        <EuiFlexItem grow={false}>
          <EuiButton iconType='refresh' onClick={load} isLoading={loading} data-test-subj='agent-groups-reload'>
            Reload
          </EuiButton>
        </EuiFlexItem>
      </EuiFlexGroup>
      <EuiSpacer size='m' />
      <AgentSelectTable agents={agents} selected={selected} onChange={setSelected} isLoading={loading} />
      {modal && (
        <EditGroupsModal
          mode={modal}
          agents={chosen}
          onClose={() => setModal(undefined)}
          onDone={load}
        />
      )}
    </div>
  );
};
