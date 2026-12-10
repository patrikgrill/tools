// IP Subnet Calculator – calculation core (IPv4 & IPv6, BigInt based)
// Runs in the browser and in Node (ES module, no dependencies).

export const LOCALE = 'en-US';
export const bitsOf = (v) => (v === 4 ? 32 : 128);
const allOnes = (bits) => (1n << BigInt(bits)) - 1n;

export function maskOf(prefix, bits) {
  return allOnes(bits) ^ ((1n << BigInt(bits - prefix)) - 1n);
}

// ---------- Parsing ----------

export function parseIPv4(s) {
  const parts = s.trim().split('.');
  if (parts.length !== 4) return null;
  let n = 0n;
  for (const p of parts) {
    if (!/^\d{1,3}$/.test(p)) return null;
    const v = Number(p);
    if (v > 255) return null;
    n = (n << 8n) | BigInt(v);
  }
  return n;
}

export function parseIPv6(input) {
  let s = input.trim().toLowerCase();
  if (s.startsWith('[') && s.endsWith(']')) s = s.slice(1, -1);
  const zone = s.indexOf('%');
  if (zone >= 0) s = s.slice(0, zone);
  if (!/^[0-9a-f:.]+$/.test(s) || !s.includes(':')) return null;

  // Embedded IPv4 address at the end (e.g. ::ffff:192.0.2.1)
  if (s.includes('.')) {
    const lastColon = s.lastIndexOf(':');
    const v4 = parseIPv4(s.slice(lastColon + 1));
    if (v4 === null) return null;
    s = s.slice(0, lastColon + 1) + (v4 >> 16n).toString(16) + ':' + (v4 & 0xffffn).toString(16);
  }

  const halves = s.split('::');
  if (halves.length > 2) return null;
  const head = halves[0] ? halves[0].split(':') : [];
  const tail = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  let groups;
  if (halves.length === 2) {
    const missing = 8 - head.length - tail.length;
    if (missing < 1) return null;
    groups = [...head, ...Array(missing).fill('0'), ...tail];
  } else {
    groups = head;
  }
  if (groups.length !== 8) return null;

  let n = 0n;
  for (const g of groups) {
    if (!/^[0-9a-f]{1,4}$/.test(g)) return null;
    n = (n << 16n) | BigInt('0x' + g);
  }
  return n;
}

function popcount(n) {
  let c = 0;
  while (n) { c += Number(n & 1n); n >>= 1n; }
  return c;
}

function isContiguousMask(mask, bits) {
  const inv = allOnes(bits) ^ mask;
  return (inv & (inv + 1n)) === 0n;
}

export function classfulPrefix(addr) {
  const first = Number(addr >> 24n);
  if (first < 128) return 8;
  if (first < 192) return 16;
  if (first < 224) return 24;
  return 32;
}

/** Splits the input into address text and mask text (mask may be null). */
export function splitInput(input) {
  const s = String(input).trim().replace(/\s+/g, ' ');
  const m = s.match(/^(\S+?)\s*(?:\/\s*|\s)(\S+)$/);
  return m ? { addrText: m[1], maskText: m[2] } : { addrText: s, maskText: null };
}

/**
 * Accepts e.g. "192.168.1.10/24", "10.0.0.1 255.255.0.0", "10.0.0.1/0.0.0.255"
 * (wildcard), "2001:db8::1/48" or just an address.
 */
export function parseInput(input) {
  const { addrText, maskText } = splitInput(input);
  if (!addrText) throw new Error('Please enter an IP address.');

  const version = addrText.includes(':') ? 6 : 4;
  const bits = bitsOf(version);
  const addr = version === 4 ? parseIPv4(addrText) : parseIPv6(addrText);
  if (addr === null) {
    throw new Error(`"${addrText}" is not a valid IPv${version} address.`);
  }

  let prefix;
  let note = '';
  const explicit = maskText !== null;

  if (maskText === null) {
    if (version === 4) {
      prefix = classfulPrefix(addr);
      note = `No prefix given – assuming classful /${prefix}.`;
    } else {
      prefix = 64;
      note = 'No prefix given – assuming /64.';
    }
  } else if (/^\d{1,3}$/.test(maskText)) {
    prefix = Number(maskText);
    if (prefix > bits) throw new Error(`Prefix /${prefix} is invalid (0–${bits}).`);
  } else if (version === 4) {
    const mask = parseIPv4(maskText);
    if (mask === null) throw new Error(`"${maskText}" is neither a prefix nor a subnet mask.`);
    if (isContiguousMask(mask, 32)) {
      prefix = popcount(mask);
    } else {
      const inv = allOnes(32) ^ mask;
      if (isContiguousMask(inv, 32)) {
        prefix = popcount(inv);
        note = `${maskText} interpreted as a wildcard mask (/${prefix}).`;
      } else {
        throw new Error(`${maskText} is not a valid subnet mask (the one bits must be contiguous).`);
      }
    }
  } else {
    throw new Error(`"${maskText}" is not a valid IPv6 prefix (0–128).`);
  }

  return { version, addr, addrText, prefix, note, explicit };
}

// ---------- Formatting ----------

export function fmt4(n) {
  return [24n, 16n, 8n, 0n].map((s) => String((n >> s) & 255n)).join('.');
}

export function fmt6full(n) {
  const g = [];
  for (let i = 7; i >= 0; i--) g.push(((n >> BigInt(i * 16)) & 0xffffn).toString(16).padStart(4, '0'));
  return g.join(':');
}

// RFC 5952: lowercase, no leading zeros, longest run of zero groups (>= 2) as ::
export function fmt6(n) {
  const g = [];
  for (let i = 7; i >= 0; i--) g.push(Number((n >> BigInt(i * 16)) & 0xffffn));
  let bestStart = -1, bestLen = 0;
  for (let i = 0; i < 8;) {
    if (g[i] !== 0) { i++; continue; }
    let j = i;
    while (j < 8 && g[j] === 0) j++;
    if (j - i > bestLen && j - i >= 2) { bestStart = i; bestLen = j - i; }
    i = j;
  }
  const hex = g.map((x) => x.toString(16));
  if (bestStart < 0) return hex.join(':');
  const left = hex.slice(0, bestStart).join(':');
  const right = hex.slice(bestStart + bestLen).join(':');
  return `${left}::${right}`;
}

export const fmt = (version, n) => (version === 4 ? fmt4(n) : fmt6(n));

export function fmtBig(n) {
  return BigInt(n).toLocaleString(LOCALE);
}

export function hex(n, bits) {
  return '0x' + n.toString(16).toUpperCase().padStart(bits / 4, '0');
}

export function ptr(version, n) {
  if (version === 4) return fmt4(n).split('.').reverse().join('.') + '.in-addr.arpa';
  return fmt6full(n).replace(/:/g, '').split('').reverse().join('.') + '.ip6.arpa';
}

// ---------- Classification ----------

const RANGES = {
  4: [
    ['0.0.0.0', 8, '"This network" (RFC 1122)', 'special'],
    ['10.0.0.0', 8, 'Private (RFC 1918)', 'private'],
    ['100.64.0.0', 10, 'Shared address space / CGNAT (RFC 6598)', 'private'],
    ['127.0.0.0', 8, 'Loopback', 'special'],
    ['169.254.0.0', 16, 'Link-local / APIPA (RFC 3927)', 'special'],
    ['172.16.0.0', 12, 'Private (RFC 1918)', 'private'],
    ['192.0.0.0', 24, 'IETF protocol assignments', 'special'],
    ['192.0.2.0', 24, 'Documentation (TEST-NET-1)', 'special'],
    ['192.88.99.0', 24, '6to4 relay anycast (deprecated)', 'special'],
    ['192.168.0.0', 16, 'Private (RFC 1918)', 'private'],
    ['198.18.0.0', 15, 'Benchmarking (RFC 2544)', 'special'],
    ['198.51.100.0', 24, 'Documentation (TEST-NET-2)', 'special'],
    ['203.0.113.0', 24, 'Documentation (TEST-NET-3)', 'special'],
    ['224.0.0.0', 4, 'Multicast', 'special'],
    ['240.0.0.0', 4, 'Reserved (class E)', 'special'],
    ['255.255.255.255', 32, 'Limited broadcast', 'special'],
  ],
  6: [
    ['::', 128, 'Unspecified', 'special'],
    ['::1', 128, 'Loopback', 'special'],
    ['::ffff:0:0', 96, 'IPv4-mapped', 'special'],
    ['64:ff9b::', 96, 'NAT64 (RFC 6052)', 'special'],
    ['100::', 64, 'Discard-only (RFC 6666)', 'special'],
    ['2000::', 3, 'Global unicast', 'public'],
    ['2001::', 32, 'Teredo', 'special'],
    ['2001:db8::', 32, 'Documentation (RFC 3849)', 'special'],
    ['2002::', 16, '6to4', 'special'],
    ['3fff::', 20, 'Documentation (RFC 9637)', 'special'],
    ['fc00::', 7, 'Unique local address / ULA (private)', 'private'],
    ['fe80::', 10, 'Link-local', 'special'],
    ['ff00::', 8, 'Multicast', 'special'],
  ],
};
const parsedRanges = {};

export function classify(version, addr) {
  const bits = bitsOf(version);
  if (!parsedRanges[version]) {
    parsedRanges[version] = RANGES[version].map(([a, p, label, kind]) => ({
      net: version === 4 ? parseIPv4(a) : parseIPv6(a), mask: maskOf(p, bits), p, label, kind,
    }));
  }
  let best = null;
  for (const r of parsedRanges[version]) {
    if ((addr & r.mask) === r.net && (!best || r.p > best.p)) best = r;
  }
  if (best) return { label: best.label, kind: best.kind };
  return version === 4
    ? { label: 'Public (globally routable)', kind: 'public' }
    : { label: 'Reserved / unassigned', kind: 'special' };
}

export function ipv4Class(addr) {
  const first = Number(addr >> 24n);
  if (first < 128) return 'A';
  if (first < 192) return 'B';
  if (first < 224) return 'C';
  if (first < 240) return 'D (multicast)';
  return 'E (reserved)';
}

// ---------- Calculation ----------

export function usableHosts(version, prefix) {
  const size = 1n << BigInt(bitsOf(version) - prefix);
  if (version === 6) return size;
  if (prefix === 32) return 1n;
  if (prefix === 31) return 2n;
  return size - 2n;
}

export function calculate(version, addr, prefix) {
  const bits = bitsOf(version);
  const mask = maskOf(prefix, bits);
  const hostmask = allOnes(bits) ^ mask;
  const network = addr & mask;
  const last = network | hostmask;
  const size = 1n << BigInt(bits - prefix);
  let firstHost = network, lastHost = last;
  if (version === 4 && prefix < 31) { firstHost = network + 1n; lastHost = last - 1n; }
  return {
    version, bits, addr, prefix, mask, hostmask, network, last, size,
    firstHost, lastHost, usable: usableHosts(version, prefix),
    type: classify(version, addr),
    cls: version === 4 ? ipv4Class(addr) : null,
  };
}

function trailingZeros(n, bits) {
  if (n === 0n) return bits;
  let c = 0;
  while ((n & 1n) === 0n) { n >>= 1n; c++; }
  return c;
}

/** Splits an address range [start, end] (inclusive) into the minimal set of CIDR blocks. */
export function rangeToCidrs(start, end, bits) {
  const out = [];
  while (start <= end) {
    let hb = trailingZeros(start, bits);
    while (hb > 0 && start + (1n << BigInt(hb)) - 1n > end) hb--;
    out.push({ network: start, prefix: bits - hb });
    start += 1n << BigInt(hb);
  }
  return out;
}

// ---------- VLSM ----------

/** Lines like "Office 50", "Servers: 20", "VLAN 10, 100" or just "30". */
export function parseRequirements(text) {
  const reqs = [];
  const lines = String(text).split(/\r?\n/);
  lines.forEach((raw, i) => {
    const line = raw.trim();
    if (!line || line.startsWith('#')) return;
    const m = line.match(/^(.*?)[\s,;:=]*(\d+)\s*$/);
    if (!m) throw new Error(`Line ${i + 1}: "${line}" – number of hosts missing.`);
    const hosts = Number(m[2]);
    if (!Number.isSafeInteger(hosts) || hosts < 1) throw new Error(`Line ${i + 1}: number of hosts must be at least 1.`);
    if (hosts > 2 ** 31) throw new Error(`Line ${i + 1}: ${hosts} hosts is too many for IPv4.`);
    reqs.push({ name: m[1].trim() || `Subnet ${reqs.length + 1}`, hosts });
  });
  return reqs;
}

export function planVlsm(baseAddr, basePrefix, reqs) {
  const bits = 32;
  const network = baseAddr & maskOf(basePrefix, bits);
  const end = network + (1n << BigInt(bits - basePrefix)); // exclusive
  const order = reqs
    .map((r, idx) => ({ ...r, idx }))
    .sort((a, b) => b.hosts - a.hosts || a.idx - b.idx);

  let cur = network;
  const allocs = [];
  for (const r of order) {
    let hb = 2;
    while ((1n << BigInt(hb)) - 2n < BigInt(r.hosts)) hb++;
    if (hb > bits - basePrefix) {
      throw new Error(`"${r.name}" (${r.hosts} hosts) needs a /${bits - hb} – larger than the base network /${basePrefix}.`);
    }
    const blk = 1n << BigInt(hb);
    cur = ((cur + blk - 1n) / blk) * blk;
    if (cur + blk > end) {
      throw new Error(`No room left for "${r.name}" (${r.hosts} hosts, /${bits - hb}) – the base network /${basePrefix} is too small.`);
    }
    allocs.push({ name: r.name, hosts: r.hosts, ...calculate(4, cur, bits - hb) });
    cur += blk;
  }
  return {
    network, prefix: basePrefix, allocs,
    used: cur - network,
    total: end - network,
    free: cur < end ? rangeToCidrs(cur, end - 1n, bits) : [],
  };
}
