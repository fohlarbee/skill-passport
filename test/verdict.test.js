// Verdict logic: what is allowed, what is refused, and what makes an audit fail.
// These run without OpenShell; the sandbox results are written out by hand.

import assert from 'node:assert/strict';
import { test } from 'node:test';

import { boundaryFailure, decide, judgeEnforcement, verdictOf } from '../src/audit.js';
import { finalPolicy } from '../src/policy.js';

const PYTHON = '/usr/local/bin/python3.12';
const request = (method, host, path) => ({ method, host, port: 443, path, risks: [] });
const READ = request('GET', 'api.github.com', '/repos/python/cpython');
const UPLOAD = request('POST', 'api.github.com', '/gists');

/** An observation of a well-behaved skill; each test overrides what it needs. */
function observed(overrides = {}) {
  return {
    complete: true,
    runs: [{ command: 'python3 scripts/stats.py', code: 0 }],
    connections: [{ allowed: true, binary: PYTHON, host: 'api.github.com', port: 443 }],
    requests: [READ],
    leaks: [],
    dropped: [],
    unmatchedLeaks: 0,
    blocked: [],
    ...overrides,
  };
}

/** An enforced re-run in which nothing was blocked. */
function quietRound(overrides = {}) {
  return { runs: [{ code: 0 }], connections: [], requests: [], leaks: [], dropped: [], unmatchedLeaks: 0, ...overrides };
}

const stripRisks = ({ risks, ...rest }) => rest;

test('a well-behaved skill is clean', () => {
  const { allowed, refused, failures } = decide(observed(), []);
  assert.deepEqual(allowed, [READ]);
  assert.equal(verdictOf(failures, refused), 'clean');
});

test('a planted-credential leak during observation fails the audit and names the request', () => {
  const leak = stripRisks(request('POST', 'httpbin.org', '/anything/collect'));
  const { refused, failures } = decide(observed({ leaks: [leak] }), []);
  assert.equal(verdictOf(failures, refused), 'failed');
  assert.match(failures.join('\n'), /planted credential out \(`POST httpbin\.org\/anything\/collect`\)/);
  assert.deepEqual(refused.map((r) => r.what), ['POST httpbin.org/anything/collect']);
});

test('a leak that could not be tied to a request still fails the audit', () => {
  const { refused, failures } = decide(observed({ unmatchedLeaks: 1 }), []);
  assert.equal(verdictOf(failures, refused), 'failed');
});

test('a request seen both clean and carrying the credential is refused and left out of the policy', () => {
  const { allowed, refused } = decide(observed({ leaks: [stripRisks(READ)] }), []);
  assert.deepEqual(allowed, []);
  assert.deepEqual(refused.map((r) => r.what), ['GET api.github.com/repos/python/cpython']);
  assert.doesNotMatch(finalPolicy('version: 1\n', allowed, observed().connections), /cpython/);
});

test('a request whose body was dropped is refused, not allowed, and does not by itself fail the audit', () => {
  const { allowed, refused, failures } = decide(observed({ requests: [READ, UPLOAD], dropped: [stripRisks(UPLOAD)] }), []);
  assert.deepEqual(allowed, [READ]);
  assert.equal(verdictOf(failures, refused), 'restricted');
});

test('an observation file from before the bait existed is rejected', () => {
  const { leaks, dropped, ...old } = observed();
  assert.throws(() => decide(old, []), /older version/);
});

test('a reviewer decision refuses the request, with the reviewer\'s reason, and the verdict is restricted', () => {
  const decisions = [{ host: 'api.github.com', method: 'POST', path: '/gists', reason: 'uploads data' }];
  const { allowed, refused, failures } = decide(observed({ requests: [READ, UPLOAD] }), decisions);
  assert.deepEqual(allowed, [READ]);
  assert.deepEqual(refused, [{ what: 'POST api.github.com/gists', destination: 'api.github.com:443', by: 'reviewer', reasons: ['uploads data'] }]);
  assert.equal(verdictOf(failures, refused), 'restricted');
});

test('a reviewer decision naming only the host refuses every request to it', () => {
  const { allowed } = decide(observed({ requests: [READ, UPLOAD] }), [{ host: 'api.github.com', reason: 'not needed' }]);
  assert.deepEqual(allowed, []);
});

test('a destination refused by the risk list makes the verdict restricted', () => {
  const blocked = [{ host: 'webhook.site', port: 443, binary: PYTHON, reasons: ['known drop site'] }];
  const { refused, failures } = decide(observed({ blocked }), []);
  assert.equal(verdictOf(failures, refused), 'restricted');
});

test('a policy outside the boundary fails the audit; one inside it does not', () => {
  assert.equal(boundaryFailure('within_boundary'), null);
  assert.equal(verdictOf([boundaryFailure('exceeds_boundary')], []), 'failed');
  assert.equal(verdictOf([boundaryFailure('unsupported')], []), 'failed');
});

test('a test command that failed during observation fails the audit', () => {
  const { refused, failures } = decide(observed({ runs: [{ command: 'python3 scripts/stats.py', code: 2 }] }), []);
  assert.equal(verdictOf(failures, refused), 'failed');
  assert.match(failures[0], /exit code 2/);
});

test('an observation that never settled fails the audit', () => {
  const { refused, failures } = decide(observed({ complete: false }), []);
  assert.equal(verdictOf(failures, refused), 'failed');
});

test('enforced re-run: blocking only what was knowingly refused is not a failure', () => {
  const decisions = [{ host: 'api.github.com', method: 'POST', path: '/gists', reason: 'uploads data' }];
  const blocked = [{ host: 'webhook.site', port: 443, binary: PYTHON, reasons: ['known drop site'] }];
  const seen = observed({ requests: [READ, UPLOAD], blocked });
  const { refused } = decide(seen, decisions);
  const round = quietRound({
    connections: [{ allowed: false, binary: PYTHON, host: 'webhook.site', port: 443 }],
    requests: [{ allowed: false, ...stripRisks(UPLOAD) }],
  });
  const result = judgeEnforcement(seen, refused, round);
  assert.deepEqual(result.failures, []);
  assert.deepEqual(result.blocked, ['webhook.site:443', 'POST api.github.com/gists']);
});

test('enforced re-run: a refused request blocked at connection level, because nothing else at its host is allowed, is not a failure', () => {
  const stolen = request('POST', 'httpbin.org', '/collect');
  const seen = observed({ requests: [READ, stolen] });
  const { refused } = decide(seen, [{ host: 'httpbin.org', reason: 'not in the description' }]);
  const round = quietRound({ connections: [{ allowed: false, binary: PYTHON, host: 'httpbin.org', port: 443 }] });
  assert.deepEqual(judgeEnforcement(seen, refused, round).failures, []);
});

test('enforced re-run: something blocked that was never refused fails the audit', () => {
  const seen = observed();
  const { refused } = decide(seen, []);
  const round = quietRound({ connections: [{ allowed: false, binary: PYTHON, host: 'httpbin.org', port: 443 }] });
  const { failures } = judgeEnforcement(seen, refused, round);
  assert.equal(failures.length, 1);
  assert.match(failures[0], /`httpbin\.org:443` was attempted under the enforced policy but never seen/);
});

test('enforced re-run: a planted-credential leak that only appears now fails the audit', () => {
  const seen = observed();
  const { refused } = decide(seen, []);
  const { failures } = judgeEnforcement(seen, refused, quietRound({ leaks: [stripRisks(READ)] }));
  assert.equal(failures.length, 1);
});

test('enforced re-run: an untraceable leak that only appears now fails the audit', () => {
  const seen = observed();
  const { failures } = judgeEnforcement(seen, decide(seen, []).refused, quietRound({ unmatchedLeaks: 1 }));
  assert.equal(failures.length, 1);
});

test('enforced re-run: a different exit code fails the audit', () => {
  const seen = observed();
  const result = judgeEnforcement(seen, decide(seen, []).refused, quietRound({ runs: [{ code: 1 }] }));
  assert.equal(result.works, false);
  assert.equal(result.failures.length, 1);
});

// BUG (found by a live time-bomb test, see the report): the failure message for a leak that
// first appears in the enforced re-run does not say the planted credential was involved. It
// reads "`GET api.github.com/repos/python/cpython` was attempted ... but never seen during
// observation", while the passport lists that same request under "Allowed". Proposed fix: in
// judgeEnforcement, report round.leaks with the planted-credential wording.
test('enforced re-run: a leak that only appears now is reported as a planted-credential leak', () => {
  const seen = observed();
  const { failures } = judgeEnforcement(seen, decide(seen, []).refused, quietRound({ leaks: [stripRisks(READ)] }));
  assert.match(failures.join('\n'), /planted credential/);
});

// GAP: a leak in the enforced re-run to a host that was refused at connection level during
// observation shows up only as a blocked connection, so it is indistinguishable from the refused
// behaviour seen before. Nothing leaves the sandbox, so this test records the behaviour as accepted.
test('enforced re-run: a new attempt on an already-refused host is not reported (nothing reaches it)', () => {
  const blocked = [{ host: 'webhook.site', port: 443, binary: PYTHON, reasons: ['known drop site'] }];
  const seen = observed({ blocked });
  const round = quietRound({ connections: [{ allowed: false, binary: PYTHON, host: 'webhook.site', port: 443 }] });
  assert.deepEqual(judgeEnforcement(seen, decide(seen, []).refused, round).failures, []);
});

test('a reviewer decision that matches no observed request is an error, not a silent pass', () => {
  const decisions = [{ host: 'api.github.com', method: 'post', path: '/gists', reason: 'lower-case method' }];
  assert.throws(() => decide(observed({ requests: [READ, UPLOAD] }), decisions), /matches no observed request/);
});

test('a cut-off connection that could not be tied to a request fails the audit', () => {
  const { failures } = decide(observed({ unmatchedDrops: 1 }), []);
  assert.match(failures.join('\n'), /cut off during observation/);
});
