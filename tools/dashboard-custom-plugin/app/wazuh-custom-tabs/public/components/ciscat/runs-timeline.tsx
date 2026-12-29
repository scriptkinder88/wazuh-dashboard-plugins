/*
 * What the manager ran, at a glance: a card for the latest assessment and a strip of the last 15 days
 * with one block for each run (green completed, red failed, blue running).
 */
import React from 'react';
import { EuiHealth, EuiPanel, EuiText, EuiTitle, EuiSpacer, EuiToolTip } from '@elastic/eui';
import { euiThemeVars } from '@osd/ui-shared-deps/theme';
import { DayRuns, RunOutcome, RunView, runOutcome, runsByDay } from './lib/status';
import { formatDate } from './lib/schedule';
import { messages } from './messages';

export const RUN_DAYS = 15;
const MAX_BLOCKS = 6;

const OUTCOME_TEXT: Record<RunOutcome, () => string> = {
  running: messages.outcomeRunning,
  ok: messages.outcomeOk,
  partial: messages.outcomePartial,
  failed: messages.outcomeFailed,
  none: messages.outcomeNone,
};
const OUTCOME_COLOR: Record<RunOutcome, string> = {
  running: 'primary',
  ok: 'success',
  partial: 'warning',
  failed: 'danger',
  none: 'subdued',
};

const blockColor = (run: RunView) => {
  const outcome = runOutcome(run);
  if (outcome === 'ok') return euiThemeVars.euiColorSuccess;
  if (outcome === 'running') return euiThemeVars.euiColorPrimary;
  if (outcome === 'partial') return euiThemeVars.euiColorWarning;
  return euiThemeVars.euiColorDanger;
};

const dayLabel = (day: string) => day.slice(8) + '/' + day.slice(5, 7);

const Day = ({ entry }: { entry: DayRuns }) => {
  const shown = entry.runs.slice(-MAX_BLOCKS);
  const hidden = entry.runs.length - shown.length;
  return (
    <div
      style={{ flex: '1 1 0', minWidth: 28, textAlign: 'center' }}
      data-test-subj={`ciscat-day-${entry.day}`}
    >
      <div
        style={{
          height: MAX_BLOCKS * 14 + 8,
          display: 'flex',
          flexDirection: 'column-reverse',
          alignItems: 'center',
          gap: 2,
        }}
      >
        {shown.map(run => (
          <EuiToolTip
            key={`${run.key}-${run.lastRun?.getTime()}`}
            content={`${run.label}: ${run.state} - ${formatDate(run.lastRun)}`}
          >
            <div
              data-test-subj='ciscat-run-block'
              aria-label={`${run.label} ${run.state}`}
              style={{ width: 18, height: 12, borderRadius: 2, background: blockColor(run) }}
            />
          </EuiToolTip>
        ))}
        {hidden > 0 && (
          <EuiText size='xs' color='subdued'>
            +{hidden}
          </EuiText>
        )}
      </div>
      <EuiText size='xs' color='subdued'>
        {dayLabel(entry.day)}
      </EuiText>
    </div>
  );
};

export const RunsTimeline = ({ runs, now = new Date() }: { runs: RunView[]; now?: Date }) => {
  const latest = runs[0];
  const outcome = runOutcome(latest);
  const days = runsByDay(runs, RUN_DAYS, now);
  return (
    <EuiPanel hasBorder paddingSize='m' data-test-subj='ciscat-runs-timeline'>
      <EuiTitle size='xs'>
        <h3>{messages.latestRunTitle()}</h3>
      </EuiTitle>
      <EuiSpacer size='s' />
      <EuiHealth color={OUTCOME_COLOR[outcome]} data-test-subj='ciscat-latest-outcome'>
        <strong>{OUTCOME_TEXT[outcome]()}</strong>
      </EuiHealth>
      {latest && (
        <EuiText size='xs' color='subdued'>
          {latest.label} - {formatDate(latest.lastRun)}
          {latest.finishedAt ? ` > ${formatDate(latest.finishedAt)}` : ''}
          <br />
          {messages.runDetail(latest.sent, latest.failed, latest.skipped)}
        </EuiText>
      )}
      <EuiSpacer size='m' />
      <EuiTitle size='xs'>
        <h3>{messages.runsTitle(RUN_DAYS)}</h3>
      </EuiTitle>
      <EuiSpacer size='s' />
      <div style={{ display: 'flex', gap: 2 }}>
        {days.map(entry => (
          <Day key={entry.day} entry={entry} />
        ))}
      </div>
      <EuiText size='xs' color='subdued'>
        {messages.runsNote()}
      </EuiText>
    </EuiPanel>
  );
};
