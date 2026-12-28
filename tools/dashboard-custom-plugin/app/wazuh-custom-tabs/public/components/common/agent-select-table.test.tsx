import React, { useState } from 'react';
import { configure, fireEvent, render, screen } from '@testing-library/react';
import { AgentSelectTable, filterAgents, SelectableAgent } from './agent-select-table';

configure({ testIdAttribute: 'data-test-subj' });

const agents: SelectableAgent[] = Array.from({ length: 60 }, (_, i) => ({
  id: String(i + 1).padStart(3, '0'),
  name: i < 40 ? `web-${i + 1}` : `db-${i + 1}`,
  status: i % 10 === 0 ? 'disconnected' : 'active',
  group: i < 40 ? ['default', 'web'] : ['default', 'db'],
}));

const Harness = ({ onSet }: { onSet?: (s: Set<string>) => void }) => {
  const [selected, setSelected] = useState<Set<string>>(new Set());
  return (
    <AgentSelectTable
      agents={agents}
      selected={selected}
      onChange={s => {
        setSelected(s);
        onSet?.(s);
      }}
    />
  );
};

describe('agent select table', () => {
  it('searches by id, name, status and group', () => {
    expect(filterAgents(agents, 'db-5').map(a => a.id)).toEqual(['050', '051', '052', '053', '054', '055', '056', '057', '058', '059'].filter(id => agents[Number(id) - 1].name.includes('db-5')));
    expect(filterAgents(agents, 'WEB')).toHaveLength(40);
    expect(filterAgents(agents, 'disconnected')).toHaveLength(6);
    expect(filterAgents(agents, '  ')).toHaveLength(60);
    expect(filterAgents(agents, 'nothing')).toHaveLength(0);
  });

  it('selects every match, not only the page, and clears', () => {
    let last = new Set<string>();
    render(<Harness onSet={s => (last = s)} />);
    expect(screen.getByTestId('agent-select-table-count').textContent).toBe('0 selected of 60');
    fireEvent.change(screen.getByTestId('agent-select-table-search'), { target: { value: 'web' } });
    fireEvent.click(screen.getByTestId('agent-select-table-select-matching'));
    expect(last.size).toBe(40); // more than the 25 of a page
    expect(screen.getByTestId('agent-select-table-count').textContent).toBe('40 selected of 60');
    fireEvent.click(screen.getByTestId('agent-select-table-clear'));
    expect(last.size).toBe(0);
  });

  it('keeps the selection when the search changes, and selects one row', () => {
    let last = new Set<string>();
    render(<Harness onSet={s => (last = s)} />);
    fireEvent.click(screen.getByLabelText(/^Select web-1$/));
    fireEvent.change(screen.getByTestId('agent-select-table-search'), { target: { value: 'db' } });
    fireEvent.click(screen.getAllByLabelText(/^Select db-/)[0]);
    expect(last.size).toBe(2);
    expect(last.has('001')).toBe(true);
  });

  it('selects and unselects the rows of the page with the header box', () => {
    let last = new Set<string>();
    render(<Harness onSet={s => (last = s)} />);
    const header = screen.getAllByLabelText('Select the agents of this page')[0];
    fireEvent.click(header);
    expect(last.size).toBe(25);
    fireEvent.click(header);
    expect(last.size).toBe(0);
  });
});
