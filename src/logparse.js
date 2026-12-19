// Turns `openshell logs` shorthand lines into connection and request events.
//
// Lines this reads (OpenShell 0.1.12):
//   NET:OPEN [MED] DENIED /usr/local/bin/python3.12(75) -> example.com:443 [policy:- engine:opa] [reason:...]
//   NET:OPEN [INFO] ALLOWED /usr/local/bin/python3.12(76) -> registry.npmjs.org:443 [policy:name engine:opa]
//   HTTP:GET [INFO] ALLOWED GET https://registry.npmjs.org/express/latest [policy:name engine:l7] [...]
// A program path may contain spaces. A connection's host is lower-cased and loses a
// trailing dot, which is the form URL parsing gives a request's host. Query strings and
// bodies are not in the log.
//
// When a request carries the planted credential, OpenShell first logs it as
// allowed by the policy and then, on the next line, as refused, with no address:
//   HTTP:GET [HIGH] DENIED GET  [policy:name engine:credential-binding] [... reason:credential_endpoint_mismatch]
// When a body cannot be inspected (compressed, or over 256 KiB) the request is
// logged as allowed and then dropped:
//   NET:FAIL [LOW] httpbin.org:443
// When the credential is in the path, the path is printed with [CREDENTIAL] in its place.

const CONNECTION =
  /NET:OPEN \[\w+\] (ALLOWED|DENIED) (.+?)\(\d+\) -> (\S+):(\d+) \[policy:(\S+) engine:\w+\]/;
const REQUEST = /HTTP:\w+ \[\w+\] (ALLOWED|DENIED) (\w+) (\S+) \[policy:(\S+) engine:\w+\]/;
const LEAK = /HTTP:\w+ \[\w+\] DENIED \w+\s+\[policy:\S+ engine:credential-binding\]/;
const DROPPED = /NET:FAIL \[\w+\] (\S+):(\d+)/;
// Lines about a program's connection or an HTTP request. One of these that the patterns above
// cannot read means the log format is not the one this tool knows, so nothing can be concluded.
const NETWORK_LINE = /NET:OPEN \[\w+\] .* -> |\] HTTP:\w+ \[/;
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
 * skill's requests are logged one at a time. A request whose path shows the
 * masked credential is a leak whatever line follows it.
 *
 * Nothing is lost silently: a credential refusal that cannot be tied to a
 * request is counted in `unmatchedLeaks`, a cut-off connection that cannot be
 * tied to one in `unmatchedDrops`, and a connection or request line in a format
 * this tool does not know (or a request with an address it cannot parse) in
 * `unreadable`. The audit fails on the first two and stops on the third.
 */
export function parseLog(text) {
  const connections = [];
  const requests = [];
  const leaks = [];
  const dropped = [];
  let unmatchedLeaks = 0;
  let unmatchedDrops = 0;
  let unreadable = 0;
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
        host: conn[3].toLowerCase().replace(/\.$/, ''), // the same form URL parsing gives a request's host
        port: Number(conn[4]),
      });
      continue;
    }
    if (DROPPED.test(line)) {
      unmatchedDrops += 1; // a connection was cut off and we cannot say which request it was
      continue;
    }
    const req = REQUEST.exec(line);
    if (req) {
      if (!URL.canParse(req[3])) {
        unreadable += 1;
        continue;
      }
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
      continue;
    }
    if (NETWORK_LINE.test(line)) unreadable += 1;
  }
  // A masked path means the credential was in it, whatever followed in the log.
  const masked = requests.filter((r) => r.url.includes(MASKED));
  return {
    connections: unique(connections),
    requests: unique(requests.filter((r) => !masked.includes(r))),
    leaks: unique([...leaks, ...masked.map(strip)]),
    dropped: unique(dropped),
    unmatchedLeaks,
    unmatchedDrops,
    unreadable,
  };
}

function isDropOf(line, request) {
  const drop = DROPPED.exec(line);
  return Boolean(drop) && request.allowed && drop[1] === request.host && Number(drop[2]) === request.port;
}
