import '@testing-library/jest-dom';
import React from 'react';
import { act, configure, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { AgentGroups } from './agent-groups';
import { fetchAllAgents, fetchGroupNames } from '../../services/wazuh-inventory';

configure({ testIdAttribute: 'data-test-subj' });

jest.mock('../../services/wazuh-inventory', () => ({
  fetchAllAgents: jest.fn(),
  fetchGroupNames: jest.fn(async () => ['default', 'web']),
}));
jest.mock('./lib/groups-api', () => ({
  ...jest.requireActual('./lib/groups-api'),
  addAgentsToGroup: jest.fn(),
}));

const agents = [
  { id: '001', name: 'web-01', status: 'active', group: ['default'] },
  { id: '002', name: 'web-02', status: 'active', group: ['default'] },
  { id: '003', name: 'db-01', status: 'disconnected', group: ['default'] },
];

describe('agent groups tab', () => {
  beforeEach(() => {
    jest.clearAllMocks();
    (fetchAllAgents as jest.Mock).mockResolvedValue(agents);
  });

  it('keeps both actions disabled until agents are selected, then opens the modal for them', async () => {
    render(<AgentGroups />);
    await waitFor(() => expect(screen.getByLabelText('Select web-01')).toBeInTheDocument());
    expect(fetchAllAgents).toHaveBeenCalledWith(['id', 'name', 'status', 'group']);
    expect(screen.getByTestId('agent-groups-add')).toBeDisabled();
    expect(screen.getByTestId('agent-groups-remove')).toBeDisabled();

    fireEvent.click(screen.getByLabelText('Select web-01'));
    fireEvent.click(screen.getByLabelText('Select web-02'));
    expect(screen.getByTestId('agent-groups-add')).not.toBeDisabled();
    await act(async () => {
      fireEvent.click(screen.getByTestId('agent-groups-add'));
    });
    expect(screen.getByTestId('edit-groups-modal')).toBeInTheDocument();
    expect(screen.getByTestId('edit-groups-count').textContent).toBe('2');
  });

  it('says so when the agents cannot be read', async () => {
    (fetchAllAgents as jest.Mock).mockRejectedValue(new Error('Permission denied: agent:read'));
    render(<AgentGroups />);
    await waitFor(() => expect(screen.getByText('Could not read the agents')).toBeInTheDocument());
    expect(screen.getByText('Permission denied: agent:read')).toBeInTheDocument();
  });
});
