import '@testing-library/jest-dom';
import React from 'react';
import { act, configure, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { EditGroupsModal } from './edit-groups-modal';
import { fetchGroupNames } from '../../services/wazuh-inventory';
import { addAgentsToGroup, createGroup, removeAgentsFromGroup } from './lib/groups-api';

configure({ testIdAttribute: 'data-test-subj' });

jest.mock('../../services/wazuh-inventory', () => ({ fetchGroupNames: jest.fn() }));
jest.mock('./lib/groups-api', () => ({
  ...jest.requireActual('./lib/groups-api'),
  createGroup: jest.fn(),
  addAgentsToGroup: jest.fn(),
  removeAgentsFromGroup: jest.fn(),
}));

const agents = [
  { id: '001', name: 'web-01', group: ['default'] },
  { id: '002', name: 'web-02', group: ['default'] },
];

const ok = (affected: string[]) => ({ affected, failed: [], totalFailed: 0, error: 0, message: 'ok' });

const open = async (mode: 'add' | 'remove', groups: string[] | Error, onDone = jest.fn()) => {
  if (groups instanceof Error) (fetchGroupNames as jest.Mock).mockRejectedValue(groups);
  else (fetchGroupNames as jest.Mock).mockResolvedValue(groups);
  render(<EditGroupsModal mode={mode} agents={agents} onClose={jest.fn()} onDone={onDone} />);
  await waitFor(() => expect(fetchGroupNames).toHaveBeenCalled());
  await act(async () => {});
  return onDone;
};

const type = (text: string) => {
  const input = document.querySelector('[data-test-subj="comboBoxSearchInput"]') as HTMLInputElement;
  fireEvent.focus(input);
  fireEvent.change(input, { target: { value: text } });
  fireEvent.keyDown(input, { key: 'Enter', code: 'Enter' });
};

describe('edit groups modal', () => {
  beforeEach(() => jest.resetAllMocks());

  it('shows the agent count and keeps Save disabled until a group is chosen', async () => {
    await open('add', ['default', 'web']);
    expect(screen.getByTestId('edit-groups-count').textContent).toBe('2');
    expect(screen.getByTestId('edit-groups-save')).toBeDisabled();
    expect(screen.getByText('To create a new group, type its name and press Enter')).toBeInTheDocument();
  });

  it('creates a group typed in the selector, then adds the agents to it', async () => {
    const order: string[] = [];
    (createGroup as jest.Mock).mockImplementation(async () => order.push('create'));
    (addAgentsToGroup as jest.Mock).mockImplementation(async () => {
      order.push('add');
      return ok(['001', '002']);
    });
    const onDone = await open('add', ['default']);
    type('web-prod');
    expect(screen.getByTestId('edit-groups-save')).not.toBeDisabled();
    await act(async () => {
      fireEvent.click(screen.getByTestId('edit-groups-save'));
    });
    await waitFor(() => expect(screen.getByTestId('edit-groups-ok-web-prod')).toBeInTheDocument());
    expect(order).toEqual(['create', 'add']);
    expect(createGroup).toHaveBeenCalledWith('web-prod');
    expect(addAgentsToGroup).toHaveBeenCalledWith(['001', '002'], 'web-prod');
    expect(onDone).toHaveBeenCalled();
  });

  it('selects a group that already exists instead of creating it', async () => {
    (addAgentsToGroup as jest.Mock).mockResolvedValue(ok(['001', '002']));
    await open('add', ['default', 'web']);
    type('web');
    expect(screen.getByTestId('edit-groups-save')).not.toBeDisabled();
    await act(async () => {
      fireEvent.click(screen.getByTestId('edit-groups-save'));
    });
    await waitFor(() => expect(screen.getByTestId('edit-groups-ok-web')).toBeInTheDocument());
    expect(createGroup).not.toHaveBeenCalled();
    expect(addAgentsToGroup).toHaveBeenCalledWith(['001', '002'], 'web');
  });

  it.each([
    ['web prod', /letters, numbers/],
    ['..', /cannot be/],
  ])('refuses the new group name %j and does not select it', async (name, message) => {
    await open('add', ['default']);
    type(name);
    expect(screen.getByText(message)).toBeInTheDocument();
    expect(screen.getByTestId('edit-groups-save')).toBeDisabled();
  });

  it('says the group could not be created and does not add the agents', async () => {
    (createGroup as jest.Mock).mockRejectedValue(new Error('Permission denied: group:create'));
    await open('add', ['default']);
    type('web-prod');
    await act(async () => {
      fireEvent.click(screen.getByTestId('edit-groups-save'));
    });
    await waitFor(() => expect(screen.getByTestId('edit-groups-failed-web-prod')).toBeInTheDocument());
    expect(screen.getAllByText(/Could not create the group/).length).toBeGreaterThan(0);
    expect(addAgentsToGroup).not.toHaveBeenCalled();
  });

  it('shows the agents that failed, with the error, and the ones that worked', async () => {
    (removeAgentsFromGroup as jest.Mock).mockResolvedValue({
      affected: ['001'],
      failed: [{ error: { code: 1701, message: 'Agent does not exist' }, id: ['002'] }],
      totalFailed: 1,
      error: 2,
      message: 'partial',
    });
    await open('remove', ['web']);
    const input = document.querySelector('[data-test-subj="comboBoxSearchInput"]') as HTMLInputElement;
    fireEvent.focus(input);
    fireEvent.click(await screen.findByText('web'));
    await act(async () => {
      fireEvent.click(screen.getByTestId('edit-groups-save'));
    });
    await waitFor(() => expect(screen.getByTestId('edit-groups-failed-web')).toBeInTheDocument());
    expect(screen.getByText('Failed agents (1)')).toBeInTheDocument();
    expect(screen.getByText('Agent does not exist')).toBeInTheDocument();
    expect(screen.getByText('Success agents (1)')).toBeInTheDocument();
  });

  it('warns when there are no groups to remove from, but not when adding', async () => {
    await open('remove', []);
    expect(screen.getByTestId('edit-groups-none')).toBeInTheDocument();
  });

  it('does not warn about missing groups when adding (a group can be created)', async () => {
    await open('add', []);
    expect(screen.queryByTestId('edit-groups-none')).toBeNull();
  });

  it('says the groups could not be loaded', async () => {
    await open('add', new Error('Permission denied: group:read'));
    expect(screen.getByTestId('edit-groups-load-error')).toBeInTheDocument();
    expect(screen.getByText('Could not load groups. Check your permissions.')).toBeInTheDocument();
  });
});
