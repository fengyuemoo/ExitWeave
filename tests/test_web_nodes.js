const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

const app = fs.readFileSync(path.join(__dirname, '..', 'exitweave', 'web', 'app.js'), 'utf8');
const start = app.indexOf('function renderRows()');
const end = app.indexOf('\nfunction renderLogs', start);
assert.ok(start >= 0 && end > start, 'renderRows should exist');
const renderRowsSource = app.slice(start, end);

test('connected node is shown first and clearly marked in the directory', () => {
  const elements = {
    'search-input': { value: '' },
    'type-filter': { value: 'all' },
    'country-filter': { value: 'all' },
    'risk-filter': { value: 'all' },
    'list-count': { textContent: '' },
    'node-rows': { innerHTML: '' },
  };
  const context = {
    state: {
      nodes: [
        { id: 'other', country: 'Other', hostname: 'other.example', ip: '192.0.2.2' },
        { id: 'active', country: 'Active', hostname: 'active.example', ip: '192.0.2.1' },
      ],
      data: { exit: { node_id: 'active' }, slots: [{ slot: 1, enabled: true, exit: { node_id: 'active' } }], platform_supported: true },
      pendingAction: null,
    },
    labels: { unknown: '未知' },
    riskLabels: { low: '低风险', medium: '中风险', high: '高风险', unknown: '风险未知' },
    $: (id) => elements[id],
    document: { querySelectorAll: () => [] },
    esc: (value) => String(value ?? ''),
  };
  vm.runInNewContext('let nodePage = 1; const pendingFav = new Map(); const pendingDelete = new Set();' + renderRowsSource + '; renderRows();', context);

  assert.ok(elements['node-rows'].innerHTML.indexOf('active.example')
    < elements['node-rows'].innerHTML.indexOf('other.example'), elements['node-rows'].innerHTML);
  assert.match(elements['node-rows'].innerHTML, /已连接/);
  assert.match(elements['node-rows'].innerHTML, /active-node-row/);
});

test('clipboard copy retains a fallback for browsers that reject the Clipboard API', () => {
  assert.ok(app.includes("document.execCommand('copy')"));
});

test('SOCKS5 address uses the configured VPS host and active port', () => {
  const start = app.indexOf('function proxyAddress(exit)');
  const end = app.indexOf('\nfunction render(data)', start);
  assert.ok(start >= 0 && end > start);
  const context = {};
  vm.runInNewContext(app.slice(start, end) +
    "; result = proxyAddress({ proxy_host: 'proxy.example.com', port: 20000 });", context);
  assert.equal(context.result, 'proxy.example.com:20000');
});

test('connection logs show protocol errors even while OpenVPN is connected', () => {
  const start = app.indexOf('function renderLogs(data)');
  const end = app.indexOf('\nfunction renderUpdate', start);
  const elements = Object.fromEntries(
    ['event-log', 'openvpn-log', 'protocol-log', 'protocol-state', 'tunnel-state']
      .map(id => [id, {}])
  );
  const context = { $: id => elements[id], esc: String };
  vm.runInNewContext(app.slice(start, end) + `
    renderLogs({
      tunnel_status: 'up',
      protocol_status: { available: false, error: 'sing-box exited',
        log: ['bind: no such device'] }
    });
  `, context);
  assert.equal(elements['protocol-log'].textContent, 'sing-box exited\nbind: no such device');
  assert.equal(elements['protocol-state'].textContent, '协议服务未运行');
  assert.equal(elements['tunnel-state'].textContent, '隧道已连接');
  vm.runInNewContext('renderLogs({ protocol_status: { available: true, log: [] } });', context);
  assert.equal(elements['protocol-state'].textContent, '协议进程正在运行');
  assert.equal(elements['protocol-log'].textContent, '暂无 sing-box 输出');
});

test('risk badge and session count are shown for nodes', () => {
  const elements = {
    'search-input': { value: '' },
    'type-filter': { value: 'all' },
    'country-filter': { value: 'all' },
    'risk-filter': { value: 'high' },
    'list-count': { textContent: '' },
    'node-rows': { innerHTML: '' },
  };
  const context = {
    state: {
      nodes: [
        { id: 'safe', country: 'JP', hostname: 'safe.example', ip: '192.0.2.1', risk_level: 'low' },
        { id: 'risky', country: 'JP', hostname: 'risky.example', ip: '192.0.2.2',
          risk_level: 'high', risk_reasons: ['many_sessions'], num_vpn_sessions: 42 },
      ],
      data: { exit: null, platform_supported: true },
      pendingAction: null,
    },
    labels: { unknown: '未知' },
    riskLabels: { low: '低风险', medium: '中风险', high: '高风险', unknown: '风险未知' },
    $: (id) => elements[id],
    document: { querySelectorAll: () => [] },
    esc: (value) => String(value ?? ''),
  };
  vm.runInNewContext('let nodePage = 1; const pendingFav = new Map(); const pendingDelete = new Set();' + renderRowsSource + '; renderRows();', context);
  assert.match(elements['node-rows'].innerHTML, /risky\.example/);
  assert.doesNotMatch(elements['node-rows'].innerHTML, /safe\.example/);
  assert.match(elements['node-rows'].innerHTML, /高风险/);
  assert.match(elements['node-rows'].innerHTML, /42 VPN会话/);
});

test('directory filters by selected slot settings and standby', () => {
  const elements = {
    'search-input': { value: '' }, 'type-filter': { value: 'all' },
    'country-filter': { value: 'all' }, 'risk-filter': { value: 'all' },
    'list-count': { textContent: '' }, 'node-rows': { innerHTML: '' },
  };
  const context = {
    state: {
      selectedSlot: 2,
      nodes: [
        { id: 'jp', country: '日本', country_short: 'JP', hostname: 'jp.example', ip: '192.0.2.1', ip_type: 'residential' },
        { id: 'kr', country: '韩国', country_short: 'KR', hostname: 'kr.example', ip: '192.0.2.2', ip_type: 'hosting' },
      ],
      data: { exit: null, platform_supported: true, standby_target: 3,
        standby_by_slot: { '1': ['jp'], '2': ['kr'] },
        slots: [
          { slot: 1, enabled: true, exit: null, settings: { mode: 'fixed_region', force_country: 'JP', ip_type: 'all' } },
          { slot: 2, enabled: true, exit: null, settings: { mode: 'fixed_region', force_country: 'KR', ip_type: 'all' } },
        ] },
      pendingAction: null,
    },
    labels: { residential: '家宽住宅', hosting: '机房', unknown: '未知' },
    riskLabels: { low: '低风险', medium: '中风险', high: '高风险', unknown: '风险未知' },
    $: (id) => elements[id],
    document: { querySelectorAll: () => [] },
    esc: (value) => String(value ?? ''),
  };
  vm.runInNewContext('let nodePage = 1; const pendingFav = new Map(); const pendingDelete = new Set();' + renderRowsSource + '; renderRows();', context);
  assert.match(elements['node-rows'].innerHTML, /kr\.example/);
  assert.doesNotMatch(elements['node-rows'].innerHTML, /jp\.example/);
  assert.match(elements['node-rows'].innerHTML, /standby-node-row/);
  assert.match(elements['list-count'].textContent, /槽位 2 目录/);
});

test('directory hides nodes connected in other slots, keeps own', () => {
  const elements = {
    'search-input': { value: '' }, 'type-filter': { value: 'all' },
    'country-filter': { value: 'all' }, 'risk-filter': { value: 'all' },
    'list-count': { textContent: '' }, 'node-rows': { innerHTML: '' },
  };
  const context = {
    state: {
      selectedSlot: 2,
      nodes: [
        { id: 'a', country: '日本', hostname: 'a.example', ip: '192.0.2.1', ip_type: 'residential' },
        { id: 'b', country: '日本', hostname: 'b.example', ip: '192.0.2.2', ip_type: 'residential' },
        { id: 'c', country: '日本', hostname: 'c.example', ip: '192.0.2.3', ip_type: 'residential' },
      ],
      data: { exit: { node_id: 'a' }, platform_supported: true, standby_target: 3,
        standby_by_slot: { '2': [] },
        slots: [
          { slot: 1, enabled: true, exit: { node_id: 'a' }, settings: { mode: 'auto', ip_type: 'all' } },
          { slot: 2, enabled: true, exit: { node_id: 'b' }, settings: { mode: 'auto', ip_type: 'all' } },
        ] },
      pendingAction: null,
    },
    labels: { residential: '家宽住宅', hosting: '机房', unknown: '未知' },
    riskLabels: { low: '低风险', medium: '中风险', high: '高风险', unknown: '风险未知' },
    $: (id) => elements[id],
    document: { querySelectorAll: () => [] },
    esc: (value) => String(value ?? ''),
  };
  vm.runInNewContext('let nodePage = 1; const pendingFav = new Map(); const pendingDelete = new Set();' + renderRowsSource + '; renderRows();', context);
  assert.doesNotMatch(elements['node-rows'].innerHTML, /a\.example/);
  assert.match(elements['node-rows'].innerHTML, /b\.example/);
  assert.match(elements['node-rows'].innerHTML, /已连接/);
  assert.match(elements['node-rows'].innerHTML, /c\.example/);
});
