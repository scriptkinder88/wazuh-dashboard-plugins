import React, { useEffect, useState } from 'react';
import {
  EuiButton,
  EuiCallOut,
  EuiCheckbox,
  EuiFlexGroup,
  EuiFlexItem,
  EuiSpacer,
  EuiText,
} from '@elastic/eui';
import { SCA_REPORT_MAX_AGENTS } from '../../../common/sca/report-limits';
import { fetchAllAgents } from '../../services/wazuh-inventory';
import { AgentSelectTable } from '../common/agent-select-table';
import { downloadBlob, requestScaReport } from './lib/sca-report-api';

interface Agent {
  id: string;
  name: string;
  status: string;
  group?: string[];
}

const errorText = (error: unknown) =>
  (error as any)?.body?.message || (error as Error)?.message || String(error);

export const ScaReport = () => {
  const [agents, setAgents] = useState<Agent[]>([]);
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [details, setDetails] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');

  useEffect(() => {
    let live = true;
    fetchAllAgents<Agent>(['id', 'name', 'status', 'group'])
      .then(list => live && setAgents([...list].sort((a, b) => a.name.localeCompare(b.name))))
      .catch(e => live && setError(errorText(e)));
    return () => {
      live = false;
    };
  }, []);

  const tooMany = selected.size > SCA_REPORT_MAX_AGENTS;

  const generate = async () => {
    setBusy(true);
    setError('');
    setNotice('');
    try {
      const result = await requestScaReport([...selected], details);
      downloadBlob(result.blob, result.filename);
      setNotice(
        result.included < result.asked
          ? `${result.filename}: ${result.included} of ${result.asked} servers; the others cannot be read with your permissions.`
          : `${result.filename}: ${result.included} server${result.included === 1 ? '' : 's'}.`,
      );
    } catch (e) {
      setError(errorText(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div data-test-subj='sca-report'>
      <EuiText size='s' color='subdued'>
        One PDF for the servers you select: executive summary, results by server, policy and CIS family, and
        optionally the detail of every control. Only the servers you can read with your Wazuh permissions are included.
      </EuiText>
      <EuiSpacer size='m' />
      {error && (
        <>
          <EuiCallOut color='danger' iconType='alert' title='The report could not be created'>
            {error}
          </EuiCallOut>
          <EuiSpacer size='m' />
        </>
      )}
      {notice && (
        <>
          <EuiCallOut color='success' iconType='check' size='s' title={notice} data-test-subj='sca-report-done' />
          <EuiSpacer size='m' />
        </>
      )}
      <EuiFlexGroup alignItems='center' gutterSize='l' responsive={false}>
        <EuiFlexItem grow={false}>
          <EuiCheckbox
            id='sca-report-details'
            label='Include the detail of every control'
            checked={details}
            onChange={e => setDetails(e.target.checked)}
            data-test-subj='sca-report-details'
          />
        </EuiFlexItem>
        <EuiFlexItem grow={false}>
          <EuiButton
            fill
            iconType='importAction'
            isLoading={busy}
            isDisabled={!selected.size || tooMany}
            onClick={generate}
            data-test-subj='sca-report-generate'
          >
            Generate PDF ({selected.size} selected)
          </EuiButton>
        </EuiFlexItem>
        {tooMany && (
          <EuiFlexItem grow={false}>
            <EuiText size='s' color='danger'>
              At most {SCA_REPORT_MAX_AGENTS} servers per report.
            </EuiText>
          </EuiFlexItem>
        )}
      </EuiFlexGroup>
      <EuiSpacer size='m' />
      <AgentSelectTable agents={agents} selected={selected} onChange={setSelected} data-test-subj='sca-report-agents' />
    </div>
  );
};
