import React from 'react';
import { configure, render, screen, waitFor } from '@testing-library/react';

configure({ testIdAttribute: 'data-test-subj' });

const mockFetch = jest.fn();
jest.mock('./lib/lists-api', () => ({ fetchGroupAgents: (g: string) => mockFetch(g) }));

import { GroupAgents } from './group-agents';

describe('GroupAgents', () => {
  beforeEach(() => mockFetch.mockReset());

  it('says a missing group does not exist yet, instead of the raw API error', async () => {
    mockFetch.mockRejectedValue(new Error('API error: ERR_BAD_REQUEST - The group does not exist'));
    render(<GroupAgents group='os-rhel9' />);
    const box = await screen.findByTestId('ciscat-group-agents-error');
    expect(box.textContent).toMatch(/group "os-rhel9" does not exist in Wazuh yet/);
    expect(box.textContent).not.toMatch(/ERR_BAD_REQUEST/);
  });

  it('shows any other failure with its reason', async () => {
    mockFetch.mockRejectedValue(new Error('Timeout'));
    render(<GroupAgents group='os-rhel9' />);
    const box = await screen.findByTestId('ciscat-group-agents-error');
    expect(box.textContent).toMatch(/Could not read the servers of this group: Timeout/);
  });

  it('shows nothing when no group is chosen', async () => {
    const { container } = render(<GroupAgents group='' />);
    await waitFor(() => expect(container.innerHTML).toBe(''));
    expect(mockFetch).not.toHaveBeenCalled();
  });
});
