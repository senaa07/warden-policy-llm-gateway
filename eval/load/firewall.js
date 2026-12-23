// One iteration = one run: CALLS tool calls in a row. run.py puts `const DATA = {...}` in front.
import http from 'k6/http';
import exec from 'k6/execution';
import { Counter, Trend } from 'k6/metrics';

const first = new Trend('first_call', true);
const next = new Trend('next_calls', true);
const failed = new Counter('failed_calls');

export const options = {
  scenarios: {
    load: {
      executor: 'shared-iterations',
      vus: DATA.vus,
      iterations: DATA.runs.length,
      maxDuration: '50s', // the service token lives 60 s
    },
  },
  summaryTrendStats: ['count', 'med', 'p(95)', 'p(99)', 'max'],
};

export default function () {
  const [run, capability] = DATA.runs[exec.scenario.iterationInTest];
  for (let step = 1; step <= DATA.calls; step++) {
    const r = http.post(
      'http://firewall:8080/v1/toolcalls',
      JSON.stringify({ run_id: run, step, tool: DATA.tool, args: DATA.args, executor: DATA.executor }),
      {
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${DATA.token}`,
          'X-Warden-Capability': `Capability ${capability}`,
        },
        timeout: '45s',
      },
    );
    if (r.status !== 200 || r.json('status') !== 'allowed') {
      failed.add(1);
      console.error(`step ${step}: ${r.status} ${String(r.body).slice(0, 160)}`);
      return;
    }
    (step === 1 ? first : next).add(r.timings.duration);
  }
}

export function handleSummary(data) {
  const v = (m) => (data.metrics[m] ? data.metrics[m].values : null);
  return {
    stdout: JSON.stringify({
      first: v('first_call'), next: v('next_calls'), http: v('http_reqs'),
      failed: (v('failed_calls') || { count: 0 }).count, ms: data.state.testRunDurationMs,
    }),
  };
}
