import React from 'react';
import { configure, render, screen, within } from '@testing-library/react';
import '@testing-library/jest-dom';

configure({ testIdAttribute: 'data-test-subj' });

jest.mock(
  '@osd/ui-shared-deps/theme',
  () => ({
    euiThemeVars: {
      euiColorSuccess: '#017D73',
      euiColorDanger: '#BD271E',
      euiColorPrimary: '#006BB4',
      euiColorWarning: '#F5A700',
    },
  }),
  { virtual: true },
);

import { RunsTimeline } from './runs-timeline';

const run = (key: string, lastRun: Date, state: string, sent: number, failed: number) => ({
  key,
  label: key,
  state,
  lastRun,
  finishedAt: undefined,
  sent,
  failed,
  skipped: 0,
  isRunNow: false,
});
const now = new Date(2026, 11, 29, 12, 0, 0);

describe('RunsTimeline', () => {
  it('says that nothing ran yet', () => {
    render(<RunsTimeline runs={[]} now={now} />);
    expect(screen.getByTestId('ciscat-latest-outcome').textContent).toBe('No assessment has run yet');
    expect(screen.queryAllByTestId('ciscat-run-block')).toHaveLength(0);
  });

  it('shows the latest run and a block for each run on its day', () => {
    const runs = [
      run('latest', new Date(2026, 11, 29, 9, 0), 'running', 0, 0),
      run('yesterday', new Date(2026, 11, 28, 22, 0), 'ok', 5, 0),
      run('before', new Date(2026, 11, 27, 22, 0), 'error', 0, 2),
    ];
    render(<RunsTimeline runs={runs} now={now} />);
    expect(screen.getByTestId('ciscat-latest-outcome').textContent).toBe('Running now');
    expect(screen.getAllByTestId('ciscat-run-block')).toHaveLength(3);
    const today = screen.getByTestId('ciscat-day-2026-12-29');
    expect(within(today).getAllByTestId('ciscat-run-block')).toHaveLength(1);
    expect(screen.getByLabelText('before error')).toBeInTheDocument();
    expect(screen.getByText('Assessments of the last 15 days')).toBeInTheDocument();
  });

  it('says a finished run with every server started was completed', () => {
    render(<RunsTimeline runs={[run('x', new Date(2026, 11, 29, 8, 0), 'ok', 5, 0)]} now={now} />);
    expect(screen.getByTestId('ciscat-latest-outcome').textContent).toBe('Started and completed');
    expect(screen.getByText(/5 servers started, 0 failed, 0 skipped/)).toBeInTheDocument();
  });
});
