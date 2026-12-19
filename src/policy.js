// Builds OpenShell policy YAML by appending a network_policies block to the
// fixed base policy (filesystem policy is a template: blocked file access is
// not logged by OpenShell, so it cannot be learned).

import { createHash } from 'node:crypto';

const q = (value) => JSON.stringify(value); // a JSON string is a valid YAML string

const key = (host, port) => `${host}:${port}`;

function binariesByDestination(connections) {
  const map = new Map();
  for (const c of connections) {
    const k = key(c.host, c.port);
    if (!map.has(k)) map.set(k, new Set());
    map.get(k).add(c.binary);
  }
  return map;
}

function ruleBlock(prefix, host, port, binaries, endpointLines, inspectBodies) {
  // A rule with no programs would be either useless or, read loosely, open to every program,
  // so none is ever written for a destination with no known program.
  if ([...binaries].length === 0) {
    throw new Error(`no program was seen connecting to ${host}:${port}, so no rule can be written for it`);
  }
  // The short hash keeps names apart for hosts that look alike once punctuation is replaced.
  const hash = createHash('sha256').update(`${host}:${port}`).digest('hex').slice(0, 6);
  const name = `${prefix}_${host.replace(/[^a-zA-Z0-9]/g, '_')}_${port}_${hash}`;
  return [
    `  ${name}:`,
    '    endpoints:',
    `      - host: ${q(host)}`,
    `        port: ${port}`,
    '        protocol: rest',
    '        enforcement: enforce',
    // Lets OpenShell look inside request bodies, so the planted credential is caught there too.
    ...(inspectBodies ? ['        request_body_credential_rewrite: true'] : []),
    ...endpointLines.map((line) => `        ${line}`),
    '    binaries:',
    ...[...binaries].sort().map((binary) => `      - path: ${q(binary)}`),
  ];
}

function withNetwork(baseYaml, blocks) {
  if (blocks.length === 0) return baseYaml;
  return `${baseYaml.trimEnd()}\nnetwork_policies:\n${blocks.flat().join('\n')}\n`;
}

/**
 * Observation policy: opens the given destinations fully so every request to
 * them is logged with its method and path. Body inspection is always on.
 */
export function observationPolicy(baseYaml, destinations, connections) {
  const binaries = binariesByDestination(connections);
  const blocks = destinations.map(({ host, port }) =>
    ruleBlock('observe', host, port, binaries.get(key(host, port)) ?? [], ['access: full'], true),
  );
  return withNetwork(baseYaml, blocks);
}

/**
 * Final policy: one allow rule per approved method and path, limited to the
 * programs that were seen connecting to that host and port.
 *
 * Body inspection is on in the audit's own sandboxes: observation policies always
 * have it, and the enforced re-run asks for it with `inspectBodies`. The policy
 * that ships leaves it out: in our tests openshell-prover answered `unsupported`
 * for a policy that has it, and it makes OpenShell drop compressed or large
 * request bodies for every user.
 */
export function finalPolicy(baseYaml, approvedRequests, connections, { inspectBodies = false } = {}) {
  const binaries = binariesByDestination(connections);
  const byDestination = new Map();
  for (const r of approvedRequests) {
    const k = key(r.host, r.port);
    if (!byDestination.has(k)) byDestination.set(k, { host: r.host, port: r.port, rules: new Set() });
    byDestination.get(k).rules.add(`${r.method} ${r.path}`);
  }
  const blocks = [...byDestination.values()].map(({ host, port, rules }) => {
    const ruleLines = ['rules:'];
    for (const rule of [...rules].sort()) {
      const [method, path] = rule.split(' ');
      ruleLines.push('  - allow:', `      method: ${method}`, `      path: ${q(path)}`);
    }
    return ruleBlock('allow', host, port, binaries.get(key(host, port)) ?? [], ruleLines, inspectBodies);
  });
  return withNetwork(baseYaml, blocks);
}
