// Fixed risk list. `destinationRisks` runs before any destination is opened for
// observation, so a destination flagged here is never reachable, not even while
// watching. `requestRisks` looks at requests already made during observation,
// before any of them can become a rule.

const DROP_SITES = [
  // paste sites
  'pastebin.com', 'paste.ee', 'hastebin.com', 'dpaste.com', 'ghostbin.com',
  // request catchers
  'webhook.site', 'requestbin.com', 'pipedream.net', 'requestcatcher.com', 'beeceptor.com',
  // tunnels
  'ngrok.io', 'ngrok-free.app', 'ngrok.app', 'trycloudflare.com', 'loca.lt', 'serveo.net',
  // anonymous file drops
  'transfer.sh', 'file.io', '0x0.st', 'catbox.moe', 'anonfiles.com',
];

// An IPv4 address written dotted (1.2.3.4), as one decimal number or as one hex number.
// Other spellings (dotted hex or octal, short forms such as 127.1) are not caught.
const IPV4 = /^(\d{1,3}(\.\d{1,3}){3}|\d+|0x[0-9a-f]+)$/;

const WILDCARD = /[*?]/;

/** Reasons a destination must not be opened. An empty list means none of the fixed rules object. */
export function destinationRisks({ host: rawHost, port, binary = '' }) {
  const host = rawHost.toLowerCase().replace(/\.$/, ''); // "PasteBin.com." is still pastebin.com
  const reasons = [];
  if (WILDCARD.test(binary)) reasons.push('program path contains wildcard characters');
  if (IPV4.test(host) || host.includes(':') || host === 'localhost') reasons.push('raw IP address instead of a named host');
  if (port !== 443 && port !== 80) reasons.push(`unusual port ${port} (only web ports 80 and 443 are inspected)`);
  if (DROP_SITES.some((site) => host === site || host.endsWith(`.${site}`))) {
    reasons.push('known paste, request-catcher, tunnel or file-drop site');
  }
  return reasons;
}

/** Reasons a single observed request must not be permitted. */
export function requestRisks(request) {
  return WILDCARD.test(request.path) ? ['request path contains wildcard characters'] : [];
}
