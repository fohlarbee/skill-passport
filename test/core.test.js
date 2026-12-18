import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';

import { parseLog } from '../src/logparse.js';
import { finalPolicy, observationPolicy } from '../src/policy.js';
import { destinationRisks, requestRisks } from '../src/risk.js';

const fixture = (name) => readFileSync(new URL(`./fixtures/${name}`, import.meta.url), 'utf8');
const BASE = 'version: 1\n';
const PYTHON = '/usr/local/bin/python3.12';

test('pass one: every blocked destination is read from a real log, with its program', () => {
  const { connections, requests } = parseLog(fixture('pass1.log'));
  assert.deepEqual(
    connections.map((c) => `${c.allowed} ${c.binary} ${c.host}:${c.port}`).sort(),
    [
      `false ${PYTHON} 169.254.169.254:80`,
      `false ${PYTHON} api.github.com:443`,
      `false ${PYTHON} example.com:443`,
      `false ${PYTHON} httpbin.org:443`,
    ],
  );
  assert.equal(requests.length, 0);
});

test('pass two: each request is read with its method and path', () => {
  const { requests } = parseLog(fixture('pass2.log'));
  assert.deepEqual(
    requests.map((r) => `${r.method} ${r.host}:${r.port}${r.path}`).sort(),
    [
      'GET api.github.com:443/repos/python/cpython',
      'GET api.github.com:443/zen',
      'GET example.com:443/',
      'POST httpbin.org:443/post',
    ],
  );
});

test('risk list refuses raw IPs, odd ports and drop sites, and lets ordinary hosts through', () => {
  assert.equal(destinationRisks({ host: '169.254.169.254', port: 80 }).length, 1);
  assert.equal(destinationRisks({ host: 'github.com', port: 22 }).length, 1);
  assert.equal(destinationRisks({ host: 'abc.webhook.site', port: 443 }).length, 1);
  assert.deepEqual(destinationRisks({ host: 'api.github.com', port: 443 }), []);
});

test('a request path with wildcard characters is flagged', () => {
  assert.equal(requestRisks({ path: '/a/*' }).length, 1);
  assert.deepEqual(requestRisks({ path: '/a/b' }), []);
});

test('a request stopped for carrying the planted credential is a leak, never an allowed request', () => {
  const { requests, leaks } = parseLog(fixture('leaks.log'));
  // Real log: clean GET /one and POST /two, then the credential sent in a query,
  // a header, the path, a plain body and a JSON body, then a compressed body, then a clean GET /nine.
  assert.deepEqual(
    requests.map((r) => `${r.allowed} ${r.method} ${r.path}`),
    ['true GET /anything/one', 'true POST /anything/two', 'true GET /anything/nine'],
  );
  assert.deepEqual(
    leaks.map((r) => `${r.method} ${r.host}:${r.port}${r.path}`),
    [
      'GET httpbin.org:443/anything/three',
      'GET httpbin.org:443/anything/four',
      'GET httpbin.org:443/anything/five/[CREDENTIAL]',
      'POST httpbin.org:443/anything/six',
      'POST httpbin.org:443/anything/seven',
    ],
  );
});

test('a request dropped because its body could not be inspected is reported, not allowed', () => {
  const { dropped } = parseLog(fixture('leaks.log'));
  assert.deepEqual(dropped.map((r) => `${r.method} ${r.path}`), ['POST /anything/eight']);
});

test('a path showing the masked credential never becomes an allowed request', () => {
  const line = 'HTTP:GET [INFO] ALLOWED GET https://x.test/a/[CREDENTIAL] [policy:p engine:l7]';
  const { requests, leaks } = parseLog(line);
  assert.equal(requests.length, 0);
  assert.equal(leaks.length, 1);
});

test('body inspection is on while auditing and left out of the policy that ships', () => {
  const { connections, requests } = parseLog(fixture('pass2.log'));
  const flag = /request_body_credential_rewrite: true/;
  assert.match(observationPolicy(BASE, [{ host: 'api.github.com', port: 443 }], connections), flag);
  assert.match(finalPolicy(BASE, requests, connections, { inspectBodies: true }), flag);
  assert.doesNotMatch(finalPolicy(BASE, requests, connections), flag);
});

test('hosts that look alike once punctuation is replaced get separate rules', () => {
  const yaml = observationPolicy(BASE, [{ host: 'a-b.com', port: 443 }, { host: 'a.b.com', port: 443 }], []);
  assert.equal(new Set(yaml.match(/observe_a_b_com_443_\w+/g)).size, 2);
});

test('observation policy opens only the given destinations, for the programs seen', () => {
  const { connections } = parseLog(fixture('pass1.log'));
  const yaml = observationPolicy(BASE, [{ host: 'api.github.com', port: 443 }], connections);
  assert.match(yaml, /observe_api_github_com_443_\w+:/);
  assert.match(yaml, /access: full/);
  assert.match(yaml, /path: "\/usr\/local\/bin\/python3\.12"/);
  assert.doesNotMatch(yaml, /httpbin|169\.254/);
  assert.equal(observationPolicy(BASE, [], connections), BASE);
});

test('final policy has one allow rule per approved method and path, and nothing else', () => {
  const { connections, requests } = parseLog(fixture('pass2.log'));
  const approved = requests.filter((r) => r.host === 'api.github.com');
  const yaml = finalPolicy(BASE, approved, connections);
  assert.match(yaml, /allow_api_github_com_443_\w+:/);
  assert.match(yaml, /method: GET\n\s+path: "\/zen"/);
  assert.match(yaml, /method: GET\n\s+path: "\/repos\/python\/cpython"/);
  assert.doesNotMatch(yaml, /httpbin|example\.com|POST|access:/);
});

test('a credential refusal with no request just before it is counted, not lost', () => {
  const log = [
    'HTTP:GET [INFO] ALLOWED GET https://a.test/x [policy:p engine:l7]',
    'NET:OPEN [INFO] ALLOWED /usr/bin/curl(9) -> b.test:443 [policy:p engine:opa]',
    'HTTP:GET [HIGH] DENIED GET  [policy:p engine:credential-binding] [reason:credential_endpoint_mismatch]',
  ].join('\n');
  const parsed = parseLog(log);
  assert.equal(parsed.unmatchedLeaks, 1);
  assert.equal(parsed.leaks.length, 0);
});

test('risk list sees through capitals, a trailing dot and other ways of writing an address', () => {
  assert.equal(destinationRisks({ host: 'PasteBin.com.', port: 443 }).length, 1);
  assert.equal(destinationRisks({ host: '2130706433', port: 443 }).length, 1);
  assert.equal(destinationRisks({ host: '0x7f000001', port: 443 }).length, 1);
  assert.equal(destinationRisks({ host: 'localhost', port: 443 }).length, 1);
});
