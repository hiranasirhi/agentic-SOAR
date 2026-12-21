import { describe, expect, it } from 'vitest';
import { fireEvent, render, screen, within } from '@testing-library/react';
import { StageLatency } from '../src/app/Pages.jsx';

const seg = (key, label, p95, n = 3) => ({ key, label, n, mean: p95 / 2, median: p95 / 2, p90: p95, p95, max: p95 });
const latency = {
  incidents_with_timings: 4, responded: 3, verified: 2,
  targets: { mttd: 60, pipeline: 15, mttr: 480 },
  segments: [seg('mttd', 'Time to detect (MTTD)', 4), seg('pipeline', 'Pipeline (normalize + enrich + rules)', 0.2),
             seg('mttr', 'Time to respond, verified (MTTR)', 600)],
  by_severity: { '1-8': [seg('mttr', 'Time to respond, verified (MTTR)', 90, 2)], '9-10': [] },
};

describe('StageLatency', () => {
  it('shows each stage and marks targets met or missed on p95', () => {
    render(<StageLatency l={latency} />);
    const mttd = screen.getByText('Time to detect (MTTD)').closest('tr');
    expect(within(mttd).getByText('< 1m 0s')).toHaveClass('ok');
    const mttr = screen.getByText('Time to respond, verified (MTTR)').closest('tr');
    expect(within(mttr).getByText('< 8m 0s')).toHaveClass('bad');
    expect(screen.getByText(/2 verified in the lab/)).toBeInTheDocument();
  });

  it('switches to a severity band', () => {
    render(<StageLatency l={latency} />);
    fireEvent.change(screen.getByLabelText('Severity group'), { target: { value: '1-8' } });
    const mttr = screen.getByText('Time to respond, verified (MTTR)').closest('tr');
    expect(within(mttr).getByText('< 8m 0s')).toHaveClass('ok');
    expect(screen.queryByText('Time to detect (MTTD)')).toBeNull();
  });

  it('says so when nothing was timed', () => {
    render(<StageLatency l={{ ...latency, incidents_with_timings: 0 }} />);
    expect(screen.getByText('No stage timings recorded in this period')).toBeInTheDocument();
  });
});
