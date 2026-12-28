/*
 * Add agents to groups or remove them from groups. A group that does not exist can be created by
 * typing its name, and is created just before the agents are added to it.
 */
import React, { useEffect, useState } from 'react';
import {
  EuiButton,
  EuiButtonEmpty,
  EuiCallOut,
  EuiComboBox,
  EuiForm,
  EuiFormRow,
  EuiModal,
  EuiModalBody,
  EuiModalFooter,
  EuiModalHeader,
  EuiModalHeaderTitle,
  EuiText,
} from '@elastic/eui';
import { fetchGroupNames } from '../../services/wazuh-inventory';
import { SelectableAgent } from '../common/agent-select-table';
import { groupNameError } from './lib/group-name';
import {
  addAgentsToGroup,
  createGroup,
  groupErrorMessage,
  removeAgentsFromGroup,
} from './lib/groups-api';
import { GroupResult, GroupResults, RESULT_TYPE } from './result';

interface Props {
  mode: 'add' | 'remove';
  agents: SelectableAgent[];
  onClose: () => void;
  /** Called once the changes were made, so the list can be read again. */
  onDone: () => void;
}

type Option = { label: string };

export const EditGroupsModal = ({ mode, agents, onClose, onDone }: Props) => {
  const [groups, setGroups] = useState<string[]>();
  const [groupsError, setGroupsError] = useState<string>();
  const [selectedGroups, setSelectedGroups] = useState<Option[]>([]);
  // groups typed in the selector, created before the agents are added to them
  const [newGroups, setNewGroups] = useState<string[]>([]);
  const [newGroupError, setNewGroupError] = useState<string>();
  const [saving, setSaving] = useState<'idle' | 'running' | 'done'>('idle');
  const [results, setResults] = useState<GroupResult[]>([]);

  useEffect(() => {
    let live = true;
    fetchGroupNames()
      .then(list => live && setGroups(list))
      .catch(e => live && setGroupsError(groupErrorMessage(e)));
    return () => {
      live = false;
    };
  }, []);

  const loading = groups === undefined && !groupsError;
  const groupsText = mode === 'add' ? 'Select groups to add' : 'Select groups to remove';

  const onCreateGroup = (searchValue: string) => {
    const name = searchValue.trim();
    const error = groupNameError(name, [...(groups || []), ...newGroups]);
    if (error) {
      setNewGroupError(error);
      return false;
    }
    setNewGroupError(undefined);
    setNewGroups(current => [...current, name]);
    setSelectedGroups(current => [...current, { label: name }]);
    return undefined;
  };

  const save = async () => {
    setSaving('running');
    const agentIds = agents.map(a => a.id);
    const apply = async (group: string) => {
      if (mode === 'add' && newGroups.includes(group)) {
        try {
          await createGroup(group);
        } catch (error) {
          throw new Error(`Could not create the group: ${groupErrorMessage(error)}`);
        }
      }
      return mode === 'add' ? addAgentsToGroup(agentIds, group) : removeAgentsFromGroup(agentIds, group);
    };
    await Promise.allSettled(
      selectedGroups.map(({ label: group }) =>
        apply(group)
          .then(result =>
            setResults(list => [
              ...list,
              {
                group,
                result: result.error ? RESULT_TYPE.ERROR : RESULT_TYPE.SUCCESS,
                successAgents: result.affected,
                errorAgents: result.failed,
                errorMessage: result.message,
                totalErrorAgents: result.totalFailed,
              },
            ]),
          )
          .catch(error => {
            const message = groupErrorMessage(error);
            setResults(list => [
              ...list,
              {
                group,
                result: RESULT_TYPE.ERROR,
                errorMessage: message,
                errorAgents: [{ error: { message }, id: agentIds }],
                totalErrorAgents: agentIds.length,
              },
            ]);
          }),
      ),
    );
    setSaving('done');
    onDone();
  };

  const form = (
    <EuiForm component='form'>
      <EuiFormRow label='Selected agents'>
        <EuiText data-test-subj='edit-groups-count'>{agents.length}</EuiText>
      </EuiFormRow>
      <EuiFormRow
        label={groupsText}
        helpText={mode === 'add' ? 'To create a new group, type its name and press Enter' : undefined}
        isInvalid={!!newGroupError}
        error={newGroupError}
      >
        <EuiComboBox
          placeholder={groupsText}
          options={(groups || []).map(group => ({ label: group }))}
          selectedOptions={selectedGroups}
          onChange={setSelectedGroups}
          onCreateOption={mode === 'add' ? onCreateGroup : undefined}
          onSearchChange={() => setNewGroupError(undefined)}
          customOptionText='Create the group {searchValue}'
          isInvalid={!!newGroupError}
          isLoading={loading}
          data-test-subj='edit-groups-select'
        />
      </EuiFormRow>
      {groupsError ? (
        <EuiFormRow>
          <EuiCallOut color='danger' iconType='alert' title='Could not load groups. Check your permissions.' data-test-subj='edit-groups-load-error'>
            {groupsError}
          </EuiCallOut>
        </EuiFormRow>
      ) : !loading && !groups?.length && mode === 'remove' ? (
        <EuiFormRow>
          <EuiCallOut color='warning' iconType='iInCircle' title='No groups available for your permissions.' data-test-subj='edit-groups-none' />
        </EuiFormRow>
      ) : null}
    </EuiForm>
  );

  return (
    <EuiModal onClose={onClose} data-test-subj='edit-groups-modal'>
      <EuiModalHeader>
        <EuiModalHeaderTitle>
          {mode === 'add' ? 'Add groups to agents' : 'Remove groups from agents'}
        </EuiModalHeaderTitle>
      </EuiModalHeader>
      <EuiModalBody>
        {saving === 'idle' ? (
          form
        ) : (
          <GroupResults
            mode={mode}
            agents={agents}
            groups={selectedGroups.map(o => o.label)}
            results={results}
            running={saving === 'running'}
          />
        )}
      </EuiModalBody>
      <EuiModalFooter>
        {saving === 'idle' ? (
          <>
            <EuiButtonEmpty onClick={onClose}>Cancel</EuiButtonEmpty>
            <EuiButton fill onClick={save} isDisabled={loading || !selectedGroups.length} data-test-subj='edit-groups-save'>
              Save
            </EuiButton>
          </>
        ) : (
          <EuiButton fill onClick={onClose} isDisabled={saving === 'running'} data-test-subj='edit-groups-close'>
            Close
          </EuiButton>
        )}
      </EuiModalFooter>
    </EuiModal>
  );
};
