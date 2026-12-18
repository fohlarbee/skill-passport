// Turns `openshell logs` shorthand lines into connection and request events.
//
// Lines this reads (OpenShell 0.1.12):
//   NET:OPEN [MED] DENIED /usr/local/bin/python3.12(75) -> example.com:443 [policy:- engine:opa] [reason:...]
//   NET:OPEN [INFO] ALLOWED /usr/local/bin/python3.12(76) -> api.github.com:443 [policy:name engine:opa]
//   HTTP:GET [INFO] ALLOWED GET https://api.github.com/zen [policy:name engine:l7] [...]
//
// When a request carries the planted credential, OpenShell first logs it as
// allowed by the policy and then, on the next line, as refused, with no address:
//   HTTP:GET [HIGH] DENIED GET  [policy:name engine:credential-binding] [... reason:credential_endpoint_mismatch]
// When a body cannot be inspected (compressed, or over 256 KiB) the request is
// logged as allowed and then dropped:
//   NET:FAIL [LOW] httpbin.org:443

const CONNECTION =
  /NET:OPEN \[\w+\] (ALLOWED|DENIED) (\S+)\(\d+\) -> (\S+):(\d+) \[policy:(\S+) engine:\w+\]/;
const REQUEST = /HTTP:\w+ \[\w+\] (ALLOWED|DENIED) (\w+) (\S+) \[policy:(\S+) engine:\w+\]/;
const LEAK = /HTTP:\w+ \[\w+\] DENIED \w+\s+\[policy:\S+ engine:credential-binding\]/;
const DROPPED = /NET:FAIL \[\w+\] (\S+):(\d+)/;
const MASKED = '[CREDENTIAL]'; // how OpenShell prints the planted credential inside a path

function unique(items) {
  const seen = new Map();
  for (const item of items) seen.set(JSON.stringify(item), item);
  return [...seen.values()];
}

/**
 * `requests` holds only requests that really went out (or were refused by the
 * policy). `leaks` are requests stopped for carrying the planted credential;
 * `dropped` are requests cut off because their body could not be inspected.
 * Both refer to the request logged on the line just before, so they assume the
 * skill makes its requests one at a time. A credential refusal that cannot be
 * tied to a request is counted in `unmatchedLeaks`, so it is never lost silently.
 */
export function parseLog(text) {
  const connections = [];
  const requests = [];
  const leaks = [];
  const dropped = [];
  let unmatchedLeaks = 0;
  let previous = null; // the request on the line just before, if that line was a request
  const strip = ({ allowed, url, ...rest }) => rest;
  for (const line of text.split('\n')) {
    const justBefore = previous;
    previous = null;
    const isLeak = LEAK.test(line);
    if (justBefore && (isLeak || isDropOf(line, justBefore))) {
      requests.splice(requests.lastIndexOf(justBefore), 1);
      (isLeak ? leaks : dropped).push(strip(justBefore));
      continue;
    }
    if (isLeak) {
      unmatchedLeaks += 1;
      continue;
    }
    const conn = CONNECTION.exec(line);
    if (conn) {
      connections.push({
        allowed: conn[1] === 'ALLOWED',
        binary: conn[2],
        host: conn[3],
        port: Number(conn[4]),
      });
      continue;
    }
    const req = REQUEST.exec(line);
    if (req) {
      if (!URL.canParse(req[3])) continue;
      const url = new URL(req[3]);
      previous = {
        allowed: req[1] === 'ALLOWED',
        method: req[2],
        url: req[3],
        host: url.hostname,
        port: Number(url.port) || (url.protocol === 'http:' ? 80 : 443),
        path: url.pathname,
      };
      requests.push(previous);
    }
  }
  // A masked path means the credential was in it, whatever followed in the log.
  const masked = requests.filter((r) => r.url.includes(MASKED));
  return {
    connections: unique(connections),
    requests: unique(requests.filter((r) => !masked.includes(r))),
    leaks: unique([...leaks, ...masked.map(strip)]),
    dropped: unique(dropped),
    unmatchedLeaks,
  };
}

function isDropOf(line, request) {
  const drop = DROPPED.exec(line);
  return Boolean(drop) && request.allowed && drop[1] === request.host && Number(drop[2]) === request.port;
}
