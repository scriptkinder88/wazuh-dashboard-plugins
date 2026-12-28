/*
 * A list of agents to pick from: search, sort, pages, and the selection kept outside the page, so
 * "select all that match" really selects them all (a table's own select-all only takes its page).
 */
import React, { useMemo, useState } from 'react';
import {
  EuiBasicTable,
  EuiButtonEmpty,
  EuiCheckbox,
  EuiFieldSearch,
  EuiFlexGroup,
  EuiFlexItem,
  EuiHealth,
  EuiText,
} from '@elastic/eui';

export interface SelectableAgent {
  id: string;
  name: string;
  status?: string;
  group?: string[];
}

interface Props {
  agents: SelectableAgent[];
  selected: Set<string>;
  onChange: (selected: Set<string>) => void;
  isLoading?: boolean;
  'data-test-subj'?: string;
}

type SortField = 'id' | 'name' | 'status';

/** Agents whose id, name, status or a group contains the text (case-insensitive). */
export const filterAgents = (agents: SelectableAgent[], text: string) => {
  const needle = text.trim().toLowerCase();
  if (!needle) return agents;
  return agents.filter(a =>
    [a.id, a.name, a.status || '', ...(a.group || [])].some(v => String(v).toLowerCase().includes(needle)),
  );
};

export const AgentSelectTable = ({
  agents,
  selected,
  onChange,
  isLoading,
  'data-test-subj': dataTestSubj = 'agent-select-table',
}: Props) => {
  const [search, setSearch] = useState('');
  const [pageIndex, setPageIndex] = useState(0);
  const [pageSize, setPageSize] = useState(25);
  const [sort, setSort] = useState<{ field: SortField; direction: 'asc' | 'desc' }>({
    field: 'name',
    direction: 'asc',
  });

  const matching = useMemo(() => {
    const list = [...filterAgents(agents, search)];
    list.sort((a, b) => {
      const left = String(a[sort.field] ?? '');
      const right = String(b[sort.field] ?? '');
      const order = left.localeCompare(right, undefined, { numeric: true });
      return sort.direction === 'asc' ? order : -order;
    });
    return list;
  }, [agents, search, sort]);

  const pageItems = matching.slice(pageIndex * pageSize, (pageIndex + 1) * pageSize);
  const toggle = (id: string, on: boolean) => {
    const next = new Set(selected);
    if (on) next.add(id);
    else next.delete(id);
    onChange(next);
  };
  const addAll = (items: SelectableAgent[]) => onChange(new Set([...selected, ...items.map(a => a.id)]));
  const allMatchingSelected = matching.length > 0 && matching.every(a => selected.has(a.id));
  const pageSelected = pageItems.length > 0 && pageItems.every(a => selected.has(a.id));

  return (
    <div data-test-subj={dataTestSubj}>
      <EuiFlexGroup alignItems='center' gutterSize='m' responsive={false} wrap>
        <EuiFlexItem grow={2}>
          <EuiFieldSearch
            fullWidth
            placeholder='Search by ID, name, status or group'
            value={search}
            onChange={e => {
              setSearch(e.target.value);
              setPageIndex(0);
            }}
            isClearable
            aria-label='Search agents'
            data-test-subj={`${dataTestSubj}-search`}
          />
        </EuiFlexItem>
        <EuiFlexItem grow={false}>
          <EuiText size='s' data-test-subj={`${dataTestSubj}-count`}>
            {selected.size} selected of {agents.length}
          </EuiText>
        </EuiFlexItem>
        <EuiFlexItem grow={false}>
          <EuiButtonEmpty
            size='s'
            isDisabled={!matching.length || allMatchingSelected}
            onClick={() => addAll(matching)}
            data-test-subj={`${dataTestSubj}-select-matching`}
          >
            {search.trim() ? `Select the ${matching.length} that match` : `Select all ${matching.length}`}
          </EuiButtonEmpty>
        </EuiFlexItem>
        <EuiFlexItem grow={false}>
          <EuiButtonEmpty
            size='s'
            isDisabled={!selected.size}
            onClick={() => onChange(new Set())}
            data-test-subj={`${dataTestSubj}-clear`}
          >
            Clear selection
          </EuiButtonEmpty>
        </EuiFlexItem>
      </EuiFlexGroup>
      <EuiBasicTable
        items={pageItems}
        itemId='id'
        loading={isLoading}
        columns={[
          {
            name: (
              <EuiCheckbox
                id={`${dataTestSubj}-page`}
                aria-label='Select the agents of this page'
                checked={pageSelected}
                onChange={e => (e.target.checked ? addAll(pageItems) : onChange(new Set([...selected].filter(id => !pageItems.some(a => a.id === id)))))}
              />
            ),
            width: '40px',
            render: (agent: SelectableAgent) => (
              <EuiCheckbox
                id={`${dataTestSubj}-${agent.id}`}
                aria-label={`Select ${agent.name}`}
                checked={selected.has(agent.id)}
                onChange={e => toggle(agent.id, e.target.checked)}
              />
            ),
          },
          { field: 'id', name: 'ID', width: '80px', sortable: true },
          {
            field: 'name',
            name: 'Server',
            sortable: true,
            render: (name: string) => <span className='wazuhCustomTabs__wrap'>{name}</span>,
          },
          {
            field: 'status',
            name: 'Status',
            width: '140px',
            sortable: true,
            render: (status?: string) => (
              <EuiHealth color={status === 'active' ? 'success' : 'subdued'}>{status || '-'}</EuiHealth>
            ),
          },
          {
            field: 'group',
            name: 'Groups',
            render: (group?: string[]) => (
              <span className='wazuhCustomTabs__wrap'>{(group || []).join(', ')}</span>
            ),
          },
        ]}
        sorting={{ sort }}
        pagination={{
          pageIndex,
          pageSize,
          totalItemCount: matching.length,
          pageSizeOptions: [25, 50, 100],
        }}
        onChange={({ page, sort: nextSort }: any) => {
          if (page) {
            setPageIndex(page.index);
            setPageSize(page.size);
          }
          if (nextSort) setSort(nextSort);
        }}
      />
    </div>
  );
};
