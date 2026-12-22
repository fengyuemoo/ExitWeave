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
    'list-count': { textContent: '' },
    'node-rows': { innerHTML: '' },
  };
  const context = {
    state: {
      nodes: [
        { id: 'other', country: 'Other', hostname: 'other.example', ip: '192.0.2.2' },
        { id: 'active', country: 'Active', hostname: 'active.example', ip: '192.0.2.1' },
      ],
      data: { exit: { node_id: 'active' }, platform_supported: true },
      pendingAction: null,
    },
    labels: { unknown: '未知' },
    $: (id) => elements[id],
    document: { querySelectorAll: () => [] },
    esc: (value) => String(value ?? ''),
  };
  vm.runInNewContext(renderRowsSource + '; renderRows();', context);

  assert.ok(elements['node-rows'].innerHTML.indexOf('active.example')
    < elements['node-rows'].innerHTML.indexOf('other.example'), elements['node-rows'].innerHTML);
  assert.match(elements['node-rows'].innerHTML, /当前连接/);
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
