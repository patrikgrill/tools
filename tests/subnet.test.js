import { test } from 'vitest';
import assert from 'node:assert/strict';
import * as S from '../src/subnet/subnet.js';

test('IPv4 /24', () => {
  const p = S.parseInput('192.168.1.10/24');
  const r = S.calculate(p.version, p.addr, p.prefix);
  assert.equal(S.fmt4(r.network), '192.168.1.0');
  assert.equal(S.fmt4(r.mask), '255.255.255.0');
  assert.equal(S.fmt4(r.hostmask), '0.0.0.255');
  assert.equal(S.fmt4(r.last), '192.168.1.255');
  assert.equal(S.fmt4(r.firstHost), '192.168.1.1');
  assert.equal(S.fmt4(r.lastHost), '192.168.1.254');
  assert.equal(r.usable, 254n);
  assert.equal(r.type.kind, 'private');
  assert.equal(S.ptr(4, r.addr), '10.1.168.192.in-addr.arpa');
});

test('IPv4 masks, wildcards and edge cases', () => {
  assert.equal(S.parseInput('10.0.0.1 255.255.0.0').prefix, 16);
  assert.equal(S.parseInput('10.0.0.1/255.255.255.252').prefix, 30);
  const w = S.parseInput('10.0.0.1 0.0.0.255');
  assert.equal(w.prefix, 24);
  assert.match(w.note, /wildcard/);
  assert.equal(S.parseInput('172.20.1.1').prefix, 16);
  assert.throws(() => S.parseInput('10.0.0.1 255.0.255.0'));
  assert.throws(() => S.parseInput('256.1.1.1/24'));
  assert.throws(() => S.parseInput('10.0.0.1/33'));
  const r31 = S.calculate(4, S.parseIPv4('10.0.0.0'), 31);
  assert.equal(r31.usable, 2n);
  const r32 = S.calculate(4, S.parseIPv4('10.0.0.5'), 32);
  assert.equal(r32.usable, 1n);
  assert.equal(S.calculate(4, 0n, 0).size, 4294967296n);
  assert.equal(S.classify(4, S.parseIPv4('100.64.1.1')).kind, 'private');
  assert.equal(S.classify(4, S.parseIPv4('8.8.8.8')).kind, 'public');
});

test('IPv6 parsing and formatting', () => {
  const cases = {
    '2001:db8::1': '2001:db8::1',
    '2001:0db8:0000:0000:0000:0000:0000:0001': '2001:db8::1',
    '::': '::',
    '::1': '::1',
    '1::': '1::',
    '2001:db8:0:0:1:0:0:1': '2001:db8::1:0:0:1',
    '2001:db8:0:1:1:1:1:1': '2001:db8:0:1:1:1:1:1',
    '::ffff:192.0.2.1': '::ffff:c000:201',
    'FE80::1%eth0': 'fe80::1',
  };
  for (const [inp, out] of Object.entries(cases)) assert.equal(S.fmt6(S.parseIPv6(inp)), out, inp);
  for (const bad of ['1:2:3:4:5:6:7:8:9', '1::2::3', '12345::', ':1:2:3:4:5:6:7', 'g::1', '1:2:3:4:5:6:7']) {
    assert.equal(S.parseIPv6(bad), null, bad);
  }
  const p = S.parseInput('2001:db8:abcd:12::5/48');
  const r = S.calculate(p.version, p.addr, p.prefix);
  assert.equal(S.fmt6(r.network), '2001:db8:abcd::');
  assert.equal(S.fmt6(r.last), '2001:db8:abcd:ffff:ffff:ffff:ffff:ffff');
  assert.equal(S.classify(6, S.parseIPv6('fd00::1')).kind, 'private');
  assert.equal(S.classify(6, S.parseIPv6('2a00:1450::1')).kind, 'public');
  assert.equal(S.ptr(6, S.parseIPv6('2001:db8::1')),
    '1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa');
});

test('rangeToCidrs', () => {
  const res = S.rangeToCidrs(S.parseIPv4('10.0.0.64'), S.parseIPv4('10.0.0.255'), 32)
    .map((c) => `${S.fmt4(c.network)}/${c.prefix}`);
  assert.deepEqual(res, ['10.0.0.64/26', '10.0.0.128/25']);
});

test('splitInput', () => {
  assert.deepEqual(S.splitInput(' 10.0.0.1  255.0.0.0 '), { addrText: '10.0.0.1', maskText: '255.0.0.0' });
  assert.deepEqual(S.splitInput('10.0.0.1 / 8'), { addrText: '10.0.0.1', maskText: '8' });
  assert.deepEqual(S.splitInput('fe80::1'), { addrText: 'fe80::1', maskText: null });
});

test('VLSM', () => {
  const reqs = S.parseRequirements('Office 100\nServers: 50\n# comment\nWiFi, 20\nLink 2');
  assert.equal(reqs.length, 4);
  const plan = S.planVlsm(S.parseIPv4('192.168.0.0'), 24, reqs);
  const got = plan.allocs.map((a) => `${a.name}=${S.fmt4(a.network)}/${a.prefix}`);
  assert.deepEqual(got, [
    'Office=192.168.0.0/25', 'Servers=192.168.0.128/26', 'WiFi=192.168.0.192/27', 'Link=192.168.0.224/30',
  ]);
  assert.deepEqual(plan.free.map((c) => `${S.fmt4(c.network)}/${c.prefix}`),
    ['192.168.0.228/30', '192.168.0.232/29', '192.168.0.240/28']);
  assert.throws(() => S.planVlsm(S.parseIPv4('192.168.0.0'), 24, [{ name: 'A', hosts: 200 }, { name: 'B', hosts: 100 }]));
});
