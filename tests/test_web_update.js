const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

const app = fs.readFileSync(path.join(__dirname, '..', 'exitweave', 'web', 'app.js'), 'utf8');

function extractFunction(name, pattern, suffix = '') {
  const match = app.match(pattern);
  assert.ok(match, name + ' should exist');
  return suffix ? match[0].replace(suffix, '') : match[0];
}

const renderSource = extractFunction(
  'renderUpdate',
  /function renderUpdate\(data\) \{[\s\S]*?\n\}/,
);
const applySource = extractFunction(
  'applyUpdate',
  /async function applyUpdate\(\) \{[\s\S]*?\n\}/,
);

function makeContext(update, post) {
  const elements = Object.fromEntries(
    ['update-state', 'update-message', 'update-detail', 'update-check-button', 'update-apply-button']
      .map((id) => [id, { textContent: '', className: '', disabled: false }]),
  );
  const values = new Map();
  const scheduled = [];
  let reloadCount = 0;
  const context = {
    state: { data: { update } },
    document: { getElementById: (id) => elements[id] },
    sessionStorage: {
      getItem: (key) => values.get(key) || null,
      setItem: (key, value) => values.set(key, value),
      removeItem: (key) => values.delete(key),
    },
    window: { confirm: () => true, location: { reload: () => reloadCount++ } },
    setTimeout: (callback) => scheduled.push(callback),
    $: (id) => elements[id],
    post,
    note: () => {},
  };
  vm.runInNewContext(renderSource + '; ' + applySource, context);
  return { context, elements, values, scheduled, reloadCount: () => reloadCount };
}

test('ambiguous update request failure keeps polling until server reports status', async () => {
  const fixture = makeContext({ latest_commit: 'b'.repeat(40) }, async () => {
    throw Error('fetch failed');
  });
  await fixture.context.applyUpdate();

  assert.equal(fixture.values.get('exitweave-update-reload'), '1');
  assert.equal(fixture.context.state.data.update.task_status.running, true);
  assert.match(fixture.elements['update-message'].textContent, /确认任务状态/);
});

test('definitive client error clears the pending reload marker', async () => {
  const fixture = makeContext({ latest_commit: 'b'.repeat(40) }, async () => {
    const error = Error('bad request');
    error.status = 400;
    throw error;
  });
  await fixture.context.applyUpdate();

  assert.equal(fixture.values.has('exitweave-update-reload'), false);
});

test('successful task schedules a page reload', () => {
  const fixture = makeContext({}, async () => ({}));
  fixture.values.set('exitweave-update-reload', '1');
  fixture.context.renderUpdate({
    task_status: { state: 'succeeded', running: false, message: 'done' },
  });

  assert.equal(fixture.scheduled.length, 1);
  fixture.scheduled[0]();
  assert.equal(fixture.reloadCount(), 1);
});

test('idle status clears a marker when the update request was not accepted', () => {
  const fixture = makeContext({}, async () => ({}));
  fixture.values.set('exitweave-update-reload', '1');
  fixture.context.renderUpdate({ task_status: { state: 'idle', running: false } });

  assert.equal(fixture.values.has('exitweave-update-reload'), false);
  assert.equal(fixture.scheduled.length, 0);
});
