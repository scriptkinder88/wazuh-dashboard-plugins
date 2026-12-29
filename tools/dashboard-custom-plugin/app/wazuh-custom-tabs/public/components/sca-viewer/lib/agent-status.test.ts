import { scaErrorMessage, statusSuffix } from './agent-status';

describe('agent status in the SCA viewer', () => {
  it('marks only the agents that are not active', () => {
    expect(statusSuffix('active')).toBe('');
    expect(statusSuffix(undefined)).toBe('');
    expect(statusSuffix('never_connected')).toBe(' - never connected');
    expect(statusSuffix('disconnected')).toBe(' - disconnected');
    expect(statusSuffix('pending')).toBe(' - pending');
  });

  it('explains the missing database of an agent that never connected', () => {
    const raw =
      'API error: ERR_BAD_REQUEST - Error retrieving data from Wazuh DB: There is no database for agent 619. ' +
      'Please check if the agent has connected to the manager';
    expect(scaErrorMessage(raw)).toMatch(/never connected to the manager/);
    expect(scaErrorMessage(raw)).not.toMatch(/ERR_BAD_REQUEST/);
    expect(scaErrorMessage('anything', 'never_connected')).toMatch(/never connected to the manager/);
  });

  it('leaves any other error as it is', () => {
    expect(scaErrorMessage('Timeout', 'active')).toBe('Timeout');
    expect(scaErrorMessage('Permission denied: x')).toBe('Permission denied: x');
  });
});
