import { labelPolicy } from '../../../common/sca/policy-family';
import React, { useEffect, useMemo, useState } from 'react';
import {
  EuiBasicTableColumn,
  EuiCallOut,
  EuiComboBox,
  EuiDescriptionList,
  EuiFlexGroup,
  EuiFlexItem,
  EuiHealth,
  EuiInMemoryTable,
  EuiLoadingSpinner,
  EuiSelect,
  EuiSpacer,
  EuiText,
  EuiToolTip,
} from '@elastic/eui';
import { fetchAllAgents } from '../../services/wazuh-inventory';
import {
  compareChecks,
  getScaSource,
  ScaCheck,
  ScaPolicy,
  ScaResult,
  ScaSource,
} from './lib/sca-data';
import { scaErrorMessage, statusSuffix } from './lib/agent-status';

interface AgentOption {
  id: string;
  name: string;
  status?: string;
}

const RESULT_LABEL: Record<ScaResult, string> = {
  passed: 'Passed',
  failed: 'Failed',
  not_applicable: 'Not applicable',
};
const RESULT_COLOR: Record<ScaResult, string> = {
  passed: 'success',
  failed: 'danger',
  not_applicable: 'subdued',
};

const agentLabel = (a: AgentOption) => `${a.name} (${a.id})${statusSuffix(a.status)}`;

const errorText = (error: unknown) =>
  (error as any)?.body?.message || (error as Error)?.message || String(error);

const ExpandedCheck = ({ check }: { check: ScaCheck }) => (
  <EuiDescriptionList
    compressed
    listItems={[
      { title: 'Check ID', description: check.id },
      ...(check.reason ? [{ title: 'Not applicable because', description: check.reason }] : []),
      { title: 'Description', description: check.description || '-' },
      { title: 'Rationale', description: check.rationale || '-' },
      { title: 'Remediation', description: check.remediation || '-' },
      {
        title: 'Checks',
        description: check.rules.length ? (
          <code style={{ whiteSpace: 'pre-wrap' }}>{check.rules.join('\n')}</code>
        ) : (
          '-'
        ),
      },
      {
        title: 'Compliance',
        description: check.compliance.length
          ? check.compliance.map(c => `${c.key}: ${c.value}`).join('\n')
          : '-',
      },
    ]}
  />
);

export const ScaViewer = () => {
  const [source, setSource] = useState<ScaSource>();
  const [agents, setAgents] = useState<AgentOption[]>([]);
  const [agent, setAgent] = useState<AgentOption>();
  const [policies, setPolicies] = useState<ScaPolicy[]>([]);
  const [policyId, setPolicyId] = useState('');
  const [checks, setChecks] = useState<ScaCheck[]>([]);
  const [expanded, setExpanded] = useState<Record<string, React.ReactNode>>({});
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');

  useEffect(() => {
    let live = true;
    (async () => {
      try {
        const [chosen, list] = await Promise.all([
          getScaSource(),
          fetchAllAgents<{ id: string; name: string; status?: string }>(['id', 'name', 'status']),
        ]);
        if (!live) return;
        setSource(chosen);
        setAgents(list.map(a => ({ id: a.id, name: a.name, status: a.status })).sort((a, b) => a.name.localeCompare(b.name)));
      } catch (e) {
        if (live) setError(errorText(e));
      }
    })();
    return () => {
      live = false;
    };
  }, []);

  useEffect(() => {
    setPolicies([]);
    setPolicyId('');
    setChecks([]);
    if (!agent || !source) return;
    let live = true;
    setLoading(true);
    setError('');
    source
      .loadPolicies(agent.id)
      .then(list => {
        if (!live) return;
        setPolicies(list);
        if (list.length) setPolicyId(list[0].id);
      })
      .catch(e => live && setError(scaErrorMessage(errorText(e), agent.status)))
      .finally(() => live && setLoading(false));
    return () => {
      live = false;
    };
  }, [agent, source]);

  useEffect(() => {
    setChecks([]);
    setExpanded({});
    if (!agent || !source || !policyId) return;
    let live = true;
    setLoading(true);
    setError('');
    source
      .loadChecks(agent.id, policyId)
      .then(list => live && setChecks([...list].sort(compareChecks)))
      .catch(e => live && setError(scaErrorMessage(errorText(e), agent.status)))
      .finally(() => live && setLoading(false));
    return () => {
      live = false;
    };
  }, [agent, source, policyId]);

  const toggle = (check: ScaCheck) =>
    setExpanded(current => {
      const next = { ...current };
      if (next[check.id]) delete next[check.id];
      else next[check.id] = <ExpandedCheck check={check} />;
      return next;
    });

  const columns: Array<EuiBasicTableColumn<ScaCheck>> = [
    {
      name: 'CIS',
      width: '110px',
      sortable: (c: ScaCheck) => c.cis || `~${c.id}`,
      render: (c: ScaCheck) => {
        if (c.cis) {
          const reference = <span data-test-subj='sca-check-cis-reference'>{c.cis}</span>;
          return c.cisFamilyTitle ? (
            <EuiToolTip content={`Family ${c.cisFamily}: ${c.cisFamilyTitle}`}>{reference}</EuiToolTip>
          ) : (
            reference
          );
        }
        return (
          <EuiToolTip content='No CIS recommendation number; showing the check ID'>
            <span data-test-subj='sca-check-id'>{`ID ${c.id}`}</span>
          </EuiToolTip>
        );
      },
    },
    {
      field: 'title',
      name: 'Title',
      sortable: true,
      // long titles wrap in their cell instead of being cut
      render: (title: string) => <span className='wazuhCustomTabs__wrap'>{title}</span>,
    },
    {
      field: 'result',
      name: 'Result',
      width: '150px',
      sortable: true,
      render: (result: ScaResult) => (
        <EuiHealth color={RESULT_COLOR[result]}>{RESULT_LABEL[result]}</EuiHealth>
      ),
    },
    {
      name: '',
      width: '90px',
      render: (c: ScaCheck) => (
        <a
          role='button'
          tabIndex={0}
          onClick={() => toggle(c)}
          onKeyDown={e => e.key === 'Enter' && toggle(c)}
          data-test-subj='sca-check-toggle'
          style={{ whiteSpace: 'nowrap' }}
        >
          {expanded[c.id] ? 'Hide' : 'Details'}
        </a>
      ),
    },
  ];

  const policy = useMemo(() => policies.find(p => p.id === policyId), [policies, policyId]);

  return (
    <div data-test-subj='sca-viewer'>
      <EuiText size='s' color='subdued'>
        Security configuration assessment checks of one agent, with the CIS recommendation number.
        {source && (
          <>
            {' '}
            Data from the {source.kind === 'indexer' ? 'Wazuh indexer' : 'Wazuh server API'}.
          </>
        )}
      </EuiText>
      <EuiSpacer size='m' />
      {error && (
        <>
          <EuiCallOut color='danger' iconType='alert' title='Could not read the SCA data'>
            {error}
          </EuiCallOut>
          <EuiSpacer size='m' />
        </>
      )}
      <EuiFlexGroup gutterSize='m' alignItems='center'>
        <EuiFlexItem grow={2}>
          <EuiComboBox
            placeholder='Select an agent'
            singleSelection={{ asPlainText: true }}
            options={agents.map(a => ({ label: agentLabel(a), value: a.id }))}
            selectedOptions={agent ? [{ label: agentLabel(agent), value: agent.id }] : []}
            onChange={([option]) =>
              setAgent(option ? agents.find(a => a.id === option.value) : undefined)
            }
            data-test-subj='sca-agent-select'
          />
        </EuiFlexItem>
        <EuiFlexItem grow={3}>
          <EuiSelect
            disabled={!policies.length}
            options={policies.map(p => ({ value: p.id, text: labelPolicy(p) }))}
            value={policyId}
            onChange={e => setPolicyId(e.target.value)}
            aria-label='Policy'
            data-test-subj='sca-policy-select'
          />
        </EuiFlexItem>
        <EuiFlexItem grow={false}>{loading && <EuiLoadingSpinner size='m' />}</EuiFlexItem>
      </EuiFlexGroup>
      {agent && !loading && !error && !policies.length && (
        <>
          <EuiSpacer size='m' />
          <EuiCallOut size='s' title='No SCA results for this agent' iconType='iInCircle' />
        </>
      )}
      {policy && (
        <>
          <EuiSpacer size='m' />
          <EuiFlexGroup gutterSize='l' responsive={false}>
            <EuiFlexItem grow={false}><EuiHealth color='success'>Passed {policy.passed}</EuiHealth></EuiFlexItem>
            <EuiFlexItem grow={false}><EuiHealth color='danger'>Failed {policy.failed}</EuiHealth></EuiFlexItem>
            <EuiFlexItem grow={false}><EuiHealth color='subdued'>Not applicable {policy.notApplicable}</EuiHealth></EuiFlexItem>
          </EuiFlexGroup>
        </>
      )}
      {checks.length > 0 && (
        <>
          <EuiSpacer size='m' />
          <EuiInMemoryTable
            items={checks}
            columns={columns}
            itemId='id'
            itemIdToExpandedRowMap={expanded}
            pagination={{ initialPageSize: 25, pageSizeOptions: [25, 50, 100] }}
            sorting
            search={{
              box: { incremental: true, placeholder: 'Search checks' },
              filters: [
                {
                  type: 'field_value_selection',
                  field: 'result',
                  name: 'Result',
                  multiSelect: 'or',
                  options: (Object.keys(RESULT_LABEL) as ScaResult[]).map(r => ({
                    value: r,
                    name: RESULT_LABEL[r],
                  })),
                },
              ],
            }}
            data-test-subj='sca-checks-table'
          />
        </>
      )}
    </div>
  );
};
