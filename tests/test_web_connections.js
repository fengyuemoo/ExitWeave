const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

const app = fs.readFileSync(path.join(__dirname, '..', 'exitweave', 'web', 'app.js'), 'utf8');
const names = ['readConnectionRequest', 'reconcileConnectionTask', 'connect', 'refresh'];
const source = names.map((name) => {
  const match = app.match(new RegExp('(?:async )?function ' + name + '\\([^)]*\\) \\{[\\s\\S]*?\n\\}'));
  assert.ok(match, name + ' should exist');
  return match[0];
}).join('\n');

function fixture(post = async () => ({})) {
  const stored = new Map();
  const notices = [];
  const context = {
    state: { token: 'test-token', data: {}, pendingAction: null, connectionRequest: null },
    sessionStorage: {
      getItem: (key) => stored.get(key) || null,
      setItem: (key, value) => stored.set(key, value),
      removeItem: (key) => stored.delete(key),
    },
    post,
    note: (message, bad) => notices.push({ message, bad }),
    beginAction(type, nodeId) {
      if (context.state.pendingAction) return null;
      return context.state.pendingAction = { type, nodeId };
    },
    finishAction(action) {
      if (context.state.pendingAction === action) context.state.pendingAction = null;
    },
    render: (data) => { context.state.data = data; },
    syncRevealButton() {},
  };
  vm.runInNewContext(source, context);
  return { context, stored, notices };
}

test('lost connect response retains request and waits through HTTP 503', async () => {
  const f = fixture(async () => { throw Error('response lost'); });
  await f.context.connect('new');
  assert.ok(f.context.state.connectionRequest);
  assert.equal(f.context.state.pendingAction.type, 'connect');
  const error = Object.assign(Error('503'), { status: 503 });
  f.context.req = async () => { throw error; };
  await f.context.refresh();
  assert.match(f.notices.at(-1).message, /等待后台任务/);
  assert.ok(f.stored.has('exitweave-connection-request'));
});

test('page reload restores request and retries with its original ID', async () => {
  const calls = [];
  const f = fixture(async (...args) => { calls.push(args); return {}; });
  await f.context.connect('new');
  const original = f.context.state.connectionRequest.request_id;
  f.context.state.connectionRequest = f.context.readConnectionRequest();
  await f.context.reconcileConnectionTask({ state: 'idle', running: false });
  assert.equal(calls.length, 2);
  assert.equal(calls[1][1].request_id, original);
  assert.equal(calls[1][1].node_id, 'new');
});

test('completed task clears pending storage and unlocks actions', async () => {
  const f = fixture();
  await f.context.connect('new');
  const id = f.context.state.connectionRequest.request_id;
  await f.context.reconcileConnectionTask({ id, state: 'succeeded', running: false, message: 'done' });
  assert.equal(f.context.state.connectionRequest, null);
  assert.equal(f.context.state.pendingAction, null);
  assert.equal(f.stored.has('exitweave-connection-request'), false);
  assert.equal(f.notices.at(-1).bad, false);
});

test('failed task reports restoration outcome without resubmitting', async () => {
  let posts = 0;
  const f = fixture(async () => { posts++; return {}; });
  await f.context.connect('new');
  const id = f.context.state.connectionRequest.request_id;
  await f.context.reconcileConnectionTask({ id, state: 'failed', running: false,
    restored: true, message: '已重新连接原出口' });
  assert.equal(posts, 1);
  assert.equal(f.context.state.connectionRequest, null);
  assert.equal(f.notices.at(-1).bad, true);
  assert.match(f.notices.at(-1).message, /原出口/);
});

test('definitive HTTP rejection clears local task', async () => {
  const f = fixture(async () => { throw Object.assign(Error('bad node'), { status: 400 }); });
  await f.context.connect('missing');
  assert.equal(f.context.state.connectionRequest, null);
  assert.equal(f.context.state.pendingAction, null);
  assert.equal(f.stored.size, 0);
});

test('repeated clicks while connecting submit only once', async () => {
  let posts = 0;
  const f = fixture(async () => { posts++; return {}; });
  await f.context.connect('new');
  await f.context.connect('other');
  assert.equal(posts, 1);
});
