const state = {
  token: sessionStorage.getItem('exitweave-token') || '',
  nodes: [],
  data: null,
  shown: false,
  dialogOpener: null,
  pendingAction: null,
  credentialData: null,
  selectedSlot: Number(sessionStorage.getItem('exitweave-selected-slot')) || 1,
  connectionRequest: readConnectionRequest(),
};

function readConnectionRequest() {
  try {
    const pending = JSON.parse(sessionStorage.getItem('exitweave-connection-request') || 'null');
    return pending && typeof pending.request_id === 'string' && typeof pending.node_id === 'string'
      ? pending : null;
  } catch {
    sessionStorage.removeItem('exitweave-connection-request');
    return null;
  }
}

const $ = (id) => document.getElementById(id);
const labels = {
  residential: '家宽住宅',
  mobile: '移动宽带',
  hosting: '机房',
  unknown: '未知',
};
const riskLabels = { low: '低风险', medium: '中风险', high: '高风险', unknown: '风险未知' };

async function req(path, options = {}) {
  const response = await fetch(path, {
    ...options,
    headers: {
      'Content-Type': 'application/json',
      Authorization: 'Bearer ' + state.token,
      ...(options.headers || {}),
    },
  });
  const data = await response.json().catch(() => ({}));
  if (response.status === 401) {
    sessionStorage.removeItem('exitweave-token');
    state.token = '';
    login('令牌无效或已失效');
    throw Error(data.error || '需要管理令牌');
  }
  if (!response.ok) {
    const error = Error(data.error || ('请求失败（' + response.status + '）'));
    error.status = response.status;
    throw error;
  }
  return data;
}

const post = (path, body = {}) => req(path, {
  method: 'POST',
  body: JSON.stringify(body),
});

function closeUtilityDialogs() {
  document.querySelectorAll('.utility-dialog[open]').forEach((dialog) => dialog.close());
}

function closeUtilityMenu(restoreFocus = false) {
  const button = $('utility-menu-button');
  const menu = $('utility-menu-list');
  menu.classList.add('hidden');
  button.setAttribute('aria-expanded', 'false');
  if (restoreFocus) button.focus();
}

function openUtilityDialog(id, opener) {
  closeUtilityMenu();
  closeUtilityDialogs();
  state.dialogOpener = opener || document.activeElement;
  const dialog = $(id);
  if (!dialog.open) dialog.showModal();
}

function login(message = '') {
  closeUtilityMenu();
  closeUtilityDialogs();
  $('login-error').textContent = message;
  const dialog = $('token-dialog');
  if (!dialog.open) dialog.showModal();
}

function showToast(message, bad = false) {
  const toast = $('toast');
  toast.textContent = message;
  toast.classList.toggle('bad', bad);
  toast.classList.add('visible');
  clearTimeout(showToast.timer);
  showToast.timer = setTimeout(() => toast.classList.remove('visible'), 5000);
}

function note(message, bad = false) {
  const element = $('notice');
  element.textContent = message;
  element.classList.toggle('bad', bad);
  element.classList.remove('hidden');
  setTimeout(() => element.classList.add('hidden'), 5000);
  if (document.querySelector('.utility-dialog[open]')) showToast(message, bad);
}

function syncActionButtons() {
  const pending = state.pendingAction;
  const activeExit = state.data?.exit;
  const refreshButton = $('refresh-button');
  refreshButton.disabled = pending?.type === 'refresh';
  refreshButton.textContent = pending?.type === 'refresh' ? '正在刷新…' : '刷新节点';

  const disconnectButton = $('disconnect-button');
  disconnectButton.disabled = !activeExit || !!state.connectionRequest
    || !!state.data?.connection_task?.running || pending?.type === 'disconnect';
  disconnectButton.textContent = pending?.type === 'disconnect' ? '正在断开…' : '断开全部出口';
}

function beginAction(type, nodeId = '') {
  if (state.pendingAction) return null;
  const action = { type, nodeId };
  state.pendingAction = action;
  syncActionButtons();
  if (type === 'connect') renderRows();
  return action;
}

function finishAction(action) {
  if (state.pendingAction !== action) return;
  state.pendingAction = null;
  syncActionButtons();
  if (action.type === 'connect') renderRows();
}

function esc(value) {
  return String(value ?? '').replace(/[&<>\"]/g, (character) => ({
    '&': '&amp;',
    '<': '&lt;',
    '>': '&gt;',
    '"': '&quot;',
  }[character]));
}

function slotSettings(data, slot) {
  const entry = (data?.slots || []).find((x) => x.slot === slot);
  return entry?.settings || data?.slot_settings?.[String(slot)]
    || (slot === 1 ? data?.routing : null) || {};
}
function selectSlot(slot) {
  state.selectedSlot = slot;
  sessionStorage.setItem('exitweave-selected-slot', String(slot));
  nodePage = 1;
  if (state.data) {
    $('residential-toggle').checked = !!slotSettings(state.data, slot).residential_only;
    renderSlots(state.data);
    renderExitRow(state.data);
  }
  renderRows();
}
let nodePage = 1;
const pendingSlotSettings = new Map();
const pendingFav = new Map(); const pendingDelete = new Set();
function renderRows() {
  if (state.data) {
    const results = state.data.test_results || {};
    state.testResults = Object.fromEntries(
      Object.entries(results).map(([id, r]) => [id, !!r.available]));
    if (state.testingNodeId && !state.data.testing_node_id
        && results[state.testingNodeId]) {
      const r = results[state.testingNodeId];
      note((r.available ? '✓ ' : '✗ ') + (r.message || ''), !r.available);
    }
    if (state.data.testing_node_id) state.testingNodeId = state.data.testing_node_id;
    else if (state.testingNodeId && results[state.testingNodeId]) state.testingNodeId = null;
  }
  const query = $('search-input').value.trim().toLowerCase();
  const type = $('type-filter').value;
  const country = $('country-filter').value;
  const risk = $('risk-filter')?.value || 'all';
  const fav = state.favOnly ? 'fav' : 'all';
  const activeNodeIds = new Set((state.data?.slots || []).filter((x) => x.exit).map((x) => x.exit.node_id));
  const activeNodeId = state.data?.exit?.node_id;
  const selectedSlot = state.selectedSlot || 1;
  const slotEntry = (state.data?.slots || []).find((x) => x.slot === selectedSlot);
  const routing = slotEntry?.settings || state.data?.slot_settings?.[String(selectedSlot)]
    || (selectedSlot === 1 ? state.data?.routing : null) || {};
  const favorites = state.data?.favorite_node_ids || state.data?.routing?.favorite_node_ids || [];
  const standbyIds = state.data?.standby_by_slot?.[String(selectedSlot)]
    || slotEntry?.standby_node_ids || state.data?.standby_node_ids || [];
  const routingAllows = (node) => {
    if (routing.ip_type === 'residential' && !(node.ip_type === 'residential' || node.ip_type === 'mobile')) return false;
    if (routing.ip_type === 'hosting' && node.ip_type !== 'hosting') return false;
    if (routing.mode === 'favorites') return favorites.includes(node.id);
    if (routing.mode === 'fixed_region' && routing.force_country) return node.country_short === routing.force_country || node.country === routing.force_country;
    if (routing.mode === 'fixed_ip' && routing.fixed_node_id) return node.id === routing.fixed_node_id;
    return true;
  };
  const otherActiveIds = new Set((state.data?.slots || [])
    .filter((x) => x.exit && x.slot !== selectedSlot).map((x) => x.exit.node_id));
  const list = state.nodes.filter((node) => (
    !otherActiveIds.has(node.id)
    && routingAllows(node)
    && (!routing.residential_only || node.ip_type === 'residential')
    && (type === 'all' || node.ip_type === type)
    && (country === 'all' || node.country_short === country)
    && (risk === 'all' || (node.risk_level || 'unknown') === risk)
    && (fav === 'all' || (fav === 'fav') === favorites.includes(node.id))
    && [node.hostname, node.country, node.ip].join(' ').toLowerCase().includes(query)
  )).sort((left, right) => (Number(activeNodeIds.has(right.id)) - Number(activeNodeIds.has(left.id))) || (Number(standbyIds.includes(right.id)) - Number(standbyIds.includes(left.id))));
  $('list-count').textContent = '槽位 ' + selectedSlot + ' 目录 · ' + list.length + ' / ' + state.nodes.length + ' 个节点 · 预备 ' + standbyIds.length + '/' + (state.data?.standby_target || 3);
  const pageSize = 20;
  const pageCount = Math.max(1, Math.ceil(list.length / pageSize));
  if (nodePage > pageCount) nodePage = pageCount;
  const pageList = list.slice((nodePage - 1) * pageSize, nodePage * pageSize);
  const pager = $('node-pager');
  if (pager) {
    pager.innerHTML = '<button class="button secondary small" id="pager-prev" ' + (nodePage <= 1 ? 'disabled' : '') + '>上一页</button>'
      + '<span>第 ' + nodePage + ' / ' + pageCount + ' 页</span>'
      + '<button class="button secondary small" id="pager-next" ' + (nodePage >= pageCount ? 'disabled' : '') + '>下一页</button>';
    const prev = $('pager-prev'), next = $('pager-next');
    if (prev) prev.onclick = () => { nodePage -= 1; renderRows(); };
    if (next) next.onclick = () => { nodePage += 1; renderRows(); };
  }
  $('node-rows').innerHTML = pageList.length ? pageList.map((node) => (
    '<tr' + (activeNodeIds.has(node.id) ? ' class="active-node-row"' : (standbyIds.includes(node.id) ? ' class="standby-node-row"' : '')) + '><td><b>'
    + esc(node.country || '未知地区') + '</b><small>' + esc(node.hostname)
    + '</small></td><td><code>' + esc(node.ip)
    + '</code></td><td><span class="type ' + esc(node.ip_type || 'unknown') + '">'
    + (labels[node.ip_type] || labels.unknown) + '<small>'
    + esc(node.ip_type_confidence || 'low') + ' 置信度</small></span> '
    + '<span class="risk ' + esc(node.risk_level || 'unknown') + '" title="'
    + esc((node.risk_reasons || []).join(', ')) + '">'
    + (riskLabels[node.risk_level] || riskLabels.unknown)
    + (node.num_vpn_sessions ? '<small>' + node.num_vpn_sessions + ' VPN会话</small>' : '')
    + '</span></td><td>'
    + (node.ping > 0 ? Math.round(node.ping) + ' ms' : '—') + '</td><td>'
    + ((node.speed || 0) >= 1e6 ? Math.round(node.speed / 1e6) + ' Mbps' : '—')
    + '</td><td>' + (standbyIds.includes(node.id) ? '<button class="button secondary small standby-badge" disabled>预备</button> ' : '') + '<button class="button secondary small test-node" data-id="'
    + esc(node.id) + '" ' + (state.testingNodeId ? 'disabled' : '')
    + '>' + (state.testingNodeId === node.id ? '测试中…'
      : state.testResults?.[node.id] === true ? '✓ 可用'
      : state.testResults?.[node.id] === false ? '✗ 不可用' : '测试') + '</button> '
    + '<button class="button primary small connect" data-id="'
    + esc(node.id) + '" ' + ((activeNodeIds.has(node.id) || !state.data?.platform_supported || state.pendingAction?.type === 'connect'
      || state.connectionRequest || state.data?.connection_task?.running) ? 'disabled' : '')
    + '>' + (state.pendingAction?.type === 'connect' && state.pendingAction.nodeId === node.id
      ? '正在连接…' : activeNodeIds.has(node.id) ? '已连接' : '连接') + '</button> '
    + '<button class="button secondary small fav-node' + (favorites.includes(node.id) ? ' faved' : '') + '" data-id="' + esc(node.id) + '">' + (favorites.includes(node.id) ? '★ 收藏' : '☆ 收藏') + '</button> '
    + '<button class="button secondary small delete-node" data-id="'
    + esc(node.id) + '">删除</button></td></tr>'
  )).join('') : '<tr><td colspan="6" class="loading">没有符合条件的节点</td></tr>';
  document.querySelectorAll('.connect').forEach((button) => {
    button.onclick = () => connect(button.dataset.id);
  });
  document.querySelectorAll('.test-node').forEach((button) => {
    button.onclick = () => testNode(button.dataset.id);
  });
  document.querySelectorAll('.delete-node').forEach((button) => {
    button.onclick = () => deleteNode(button.dataset.id);
  });
  document.querySelectorAll('.fav-node').forEach((button) => {
    button.onclick = async () => {
      const favs = state.data.favorite_node_ids || (state.data.favorite_node_ids = []);
      if (state.data.routing) state.data.routing.favorite_node_ids = favs;
      const i = favs.indexOf(button.dataset.id);
      if (i >= 0) favs.splice(i, 1); else favs.push(button.dataset.id);
      pendingFav.set(button.dataset.id, i < 0);
      renderRows();
      await post('/api/favorite', {node_id: button.dataset.id});
      await refresh();
      pendingFav.delete(button.dataset.id);
    };
  });
}

function renderLogs(data) {
  const events = data.events || [];
  $('event-log').innerHTML = events.length ? events.map((event) => (
    '<li><time>' + esc(event.time) + '</time><span>' + esc(event.message) + '</span></li>'
  )).join('') : '<li class="log-empty">暂无事件</li>';
  const lines = data.tunnel_log || [];
  $('openvpn-log').textContent = lines.length ? lines.join('\n') : '暂无 OpenVPN 输出';
  const protocol = data.protocol_status || {};
  const protocolLines = [protocol.error, ...(protocol.log || [])].filter(Boolean);
  $('protocol-log').textContent = protocolLines.length
    ? protocolLines.join('\n') : '暂无 sing-box 输出';
  $('protocol-state').textContent = protocol.available
    ? '协议进程正在运行' : '协议服务未运行';
  $('protocol-state').className = 'pill ' + (protocol.available ? 'good' : 'muted');
  const status = data.tunnel_status || 'down';
  $('tunnel-state').textContent = status === 'up' ? '隧道已连接'
    : status === 'connecting' ? '正在握手' : '隧道未连接';
  $('tunnel-state').className = 'pill ' + (status === 'up' ? 'good'
    : status === 'connecting' ? 'working' : 'muted');
}

function renderUpdate(data) {
  const update = data || {};
  const task = update.task_status || { state: 'idle', running: false, message: '' };
  const stateElement = $('update-state');
  const messageElement = $('update-message');
  const detailElement = $('update-detail');
  const checkButton = $('update-check-button');
  const applyButton = $('update-apply-button');
  const taskRunning = !!task.running;

  let label = '尚未检查';
  let style = 'muted';
  let message = '从 GitHub 检查 ExitWeave 的最新提交。';

  if (taskRunning) {
    label = '更新中';
    style = 'working';
    message = task.message || '更新任务正在执行，请稍候。';
  } else if (task.state === 'succeeded') {
    label = '更新完成';
    style = 'good';
    message = task.message || '更新完成，ExitWeave 服务已重启。';
  } else if (task.state === 'failed') {
    label = '更新失败';
    style = 'bad';
    message = task.message || '更新任务失败，请检查 VPS 服务日志。';
  } else if (update.error) {
    label = '检查失败';
    style = 'bad';
    message = update.error;
  } else if (update.ok) {
    if (update.update_available && !update.can_update) {
      label = '暂不可更新';
      style = 'bad';
      message = update.blocked_reason || '当前环境不满足在线更新条件。';
    } else if (update.update_available) {
      label = '发现更新';
      style = 'working';
      message = '发现新的 GitHub 提交，可以更新 ExitWeave。';
    } else {
      label = '已是最新';
      style = 'good';
      message = '当前版本已经是最新版本。';
    }
  }

  stateElement.textContent = label;
  stateElement.className = 'pill ' + style;
  messageElement.textContent = message;
  const current = update.current_commit_short || '未知';
  const latest = update.latest_commit_short || '未知';
  const target = task.target_commit ? task.target_commit.slice(0, 7) : '';
  const reloadAfterUpdate = sessionStorage.getItem('exitweave-update-reload') === '1';
  detailElement.textContent = update.ok
    ? '应用版本 v' + (update.current_version || '未知') + ' · 当前提交 ' + current
      + ' · 最新提交 ' + latest
      + (update.latest_message ? ' · 提交说明 ' + update.latest_message : '')
    : target ? '目标提交 ' + target : '';
  if (task.state === 'failed') sessionStorage.removeItem('exitweave-update-reload');
  if (task.state === 'idle' && reloadAfterUpdate) {
    sessionStorage.removeItem('exitweave-update-reload');
  }
  if (task.state === 'succeeded' && reloadAfterUpdate) {
    messageElement.textContent = message + ' 页面即将重新加载。';
    sessionStorage.removeItem('exitweave-update-reload');
    setTimeout(() => window.location.reload(), 1200);
  }
  checkButton.disabled = taskRunning || state.pendingAction?.type === 'check-update';
  checkButton.textContent = state.pendingAction?.type === 'check-update' ? '正在检查…' : '检查更新';
  applyButton.disabled = taskRunning || !update.ok || !update.update_available
    || !update.can_update || !update.latest_commit
    || state.pendingAction?.type === 'apply-update';
  applyButton.textContent = taskRunning ? '更新中…'
    : state.pendingAction?.type === 'apply-update' ? '正在启动更新…' : '立即更新';
}

async function checkUpdate() {
  const action = beginAction('check-update');
  if (!action) return;
  renderUpdate(state.data?.update);
  try {
    const data = await req('/api/update/check');
    state.data = { ...(state.data || {}), update: data };
    renderUpdate(data);
    if (data.ok) note(data.update_available ? '发现新版本，请确认后更新' : '当前已经是最新版本');
  } catch (error) {
    note(error.message, true);
  } finally {
    finishAction(action);
    renderUpdate(state.data?.update);
  }
}

async function applyUpdate() {
  const update = state.data?.update;
  const commit = update?.latest_commit;
  if (!commit) {
    note('请先检查更新', true);
    return;
  }
  if (!window.confirm('更新会拉取 GitHub main 分支并重启 ExitWeave 服务。活动中的 VPN 和 SOCKS5 出口会断开，确定继续吗？')) return;
  const action = beginAction('apply-update');
  if (!action) return;
  renderUpdate(update);
  sessionStorage.setItem('exitweave-update-reload', '1');
  try {
    const result = await post('/api/update/apply', { commit });
    const task = {
      state: 'queued',
      running: true,
      message: result.message || '更新任务已启动，完成后服务会自动重启',
      target_commit: commit,
    };
    state.data.update = { ...update, task_status: task };
    renderUpdate(state.data.update);
    note(task.message);
  } catch (error) {
    if (error.status >= 400 && error.status < 500) {
      sessionStorage.removeItem('exitweave-update-reload');
      note(error.message, true);
      return;
    }
    state.data.update = {
      ...update,
      task_status: {
        state: 'queued',
        running: true,
        message: '更新请求连接中断，正在确认任务状态。',
        target_commit: commit,
      },
    };
    renderUpdate(state.data.update);
    note('更新请求连接中断，面板会继续确认更新状态。');
  } finally {
    finishAction(action);
    renderUpdate(state.data?.update);
  }
}

function proxyAddress(exit) {
  return (exit.proxy_host || '127.0.0.1') + ':' + exit.port;
}

function selectedSlotEntry(data) {
  return (data?.slots || []).find((x) => x.slot === (state.selectedSlot || 1)) || null;
}

function syncRevealButton() {
  $('reveal-button').textContent = state.shown ? '隐藏凭据' : '显示凭据';
}

// Homepage SOCKS5 row follows the selected slot (card/tab click).
function renderExitRow(data) {
  syncRevealButton();
  const slot = state.selectedSlot || 1;
  const entry = selectedSlotEntry(data);
  const exit = entry?.exit || null;
  const port = entry?.socks_port || exit?.port || '—';
  const host = exit?.proxy_host
    || (data?.proxy_settings?.remote_enabled && data.proxy_settings.public_host)
    || '127.0.0.1';
  const address = host + ':' + port;
  $('exit-heading').textContent = 'SOCKS5 连接（槽位 ' + slot + '）';
  $('empty-exit').classList.add('hidden');
  $('active-exit').classList.remove('hidden');
  $('exit-name').textContent = exit ? (exit.hostname || '已连接') : '未连接';
  $('exit-ip').textContent = exit
    ? (exit.ip || '—') + ' · ' + (labels[exit.ip_type] || labels.unknown)
    : '槽位 ' + slot + ' 未连接';
  $('proxy-address').textContent = address;
  const cred = state.shown
    ? (state.credentialData?.slots || []).find((x) => x.slot === slot) : null;
  $('proxy-url').textContent = cred
    ? 'socks5://' + encodeURIComponent(cred.username) + ':'
      + encodeURIComponent(cred.password) + '@' + address
    : 'socks5://••••••••@' + address + (exit ? '' : '（未连接）');
  $('proxy-help').textContent = exit?.remote_enabled
    ? '远程连接使用上方 VPS 地址，需要用户名和密码。SOCKS5 本身不加密认证信息，仅支持 TCP。'
    : '当前代理仅供 VPS 内部使用。需要其他设备连接时，请打开右上角“设置”中的“远程代理”。';
}

function render(data) {
  state.data = data;
  if (pendingDelete.size) data.nodes = (data.nodes || []).filter((n) => !pendingDelete.has(n.id));
  if (pendingFav.size) {
    const favs = new Set(data.favorite_node_ids || data.routing?.favorite_node_ids || []);
    pendingFav.forEach((on, id) => { if (on) favs.add(id); else favs.delete(id); });
    data.favorite_node_ids = [...favs];
    if (data.routing) data.routing.favorite_node_ids = data.favorite_node_ids;
  }
  if (pendingSlotSettings.size) {
    data.slot_settings = data.slot_settings || {};
    pendingSlotSettings.forEach((settings, slot) => {
      data.slot_settings[String(slot)] = {...data.slot_settings[String(slot)], ...settings};
      const entry = (data.slots || []).find((x) => x.slot === slot);
      if (entry) entry.settings = {...entry.settings, ...settings};
    });
  }
  if (state.selectedSlot > (data.enabled_slots || 1)) state.selectedSlot = data.enabled_slots || 1;
  state.nodes = data.nodes || [];
  $('version').textContent = 'v' + (data.version || '');
  $('node-count').textContent = state.nodes.length;
  $('last-updated').textContent = data.last_refresh
    ? '刷新于 ' + new Date(data.last_refresh * 1000).toLocaleString() : '尚未成功刷新';
  $('source-label').textContent = data.source
    ? '来源：' + data.source + (data.source_stale ? ' · 数据可能已过期' : '') : '节点来源等待中';
  $('refresh-state').textContent = data.refreshing ? '正在刷新…' : '';
  $('residential-toggle').checked = !!slotSettings(data, state.selectedSlot).residential_only;
  $('proxy-mode').textContent = data.proxy_settings?.remote_enabled ? '允许指定来源远程连接' : '仅服务器内部可用';
  const counts = Object.fromEntries(Object.keys(labels).map((key) => [
    key, state.nodes.filter((node) => node.ip_type === key).length,
  ]));
  $('type-count').textContent = counts.residential + ' / ' + counts.mobile + ' / '
    + counts.hosting + ' / ' + counts.unknown;
  const select = $('country-filter');
  const previous = select.value;
  const countryMap = new Map();
  state.nodes.forEach((node) => {
    if (!node.country_short) return;
    const entry = countryMap.get(node.country_short)
      || { name: node.country || node.country_short, count: 0 };
    entry.count += 1;
    countryMap.set(node.country_short, entry);
  });
  const countries = [...countryMap.entries()]
    .sort((a, b) => b[1].count - a[1].count || a[1].name.localeCompare(b[1].name, 'zh-CN'));
  select.innerHTML = '<option value="all">所有国家 (' + state.nodes.length + ')</option>'
    + countries.map((country) => (
      '<option value="' + esc(country[0]) + '">' + esc(country[1].name)
      + ' (' + country[1].count + ')</option>'
    )).join('');
  if (countries.some((country) => country[0] === previous)) select.value = previous;

  const activeExit = data.exit;
  if (state.credentialData?.protocol_available
      && $('credentials-dialog').open) renderProtocolLinks(state.credentialData);
  const tunnelState = data.tunnel_status || (activeExit ? 'up' : 'down');
  const switching = data.connection_task?.running || !!state.connectionRequest;
  $('connection-pill').textContent = switching ? '出口切换中' : tunnelState === 'connecting' ? '出口重连中'
    : activeExit && tunnelState === 'up' ? '出口已连接' : '尚未连接';
  $('connection-pill').className = 'pill ' + (switching || tunnelState === 'connecting' ? 'working'
    : activeExit && tunnelState === 'up' ? 'good' : 'muted');
  if (activeExit) {
    $('current-node').textContent = (data.connected_slots || 1) + ' 个槽位已连接';
    $('current-ip').textContent = (activeExit.ip || '—') + ' · '
      + (labels[activeExit.ip_type] || labels.unknown);
    $('current-port').textContent = (data.slots || []).filter((x) => x.exit).map((x) => x.socks_port).join(', ') || activeExit.port;
  } else {
    $('current-node').textContent = '未连接';
    $('current-ip').textContent = '等待选择节点';
    $('current-port').textContent = '—';
  }
  renderExitRow(data);
  if (!data.platform_supported) note(data.platform_reason || '当前平台不支持真实隧道', true);
  else if (data.error) note(data.error, true);
  renderSlots(data);
  renderRows();
  renderLogs(data);
  renderUpdate(data.update);
  syncActionButtons();
}

async function refresh() {
  if (!state.token) return;
  try {
    const data = await req('/api/status');
    await reconcileConnectionTask(data.connection_task);
    render(data);
  } catch (error) {
    if (state.connectionRequest || state.data?.connection_task?.running) {
      const startedAt = state.connectionRequest?.started_at || 0;
      if (startedAt && Date.now() - startedAt > 120000) {
        // Backend task is long finished but panel traffic goes through the
        // dead exit (503). Stop showing a stuck "switching" state forever.
        state.connectionRequest = null;
        sessionStorage.removeItem('exitweave-connection-request');
        if (state.pendingAction?.type === 'connect') finishAction(state.pendingAction);
        note('切换结果查询超时（面板可能正走已断开的出口）。请把面板域名加入 v2rayN 直连规则后刷新。', true);
        renderRows(); syncActionButtons();
        return;
      }
      note('出口切换期间网络暂时中断，正在等待后台任务结果。');
      return;
    }
    if (state.data?.update?.task_status?.running) {
      $('update-message').textContent = '服务正在重启，面板会自动继续检查。';
      return;
    }
    if (state.token) note(error.message, true);
  }
}

async function reconcileConnectionTask(task) {
  const pending = state.connectionRequest;
  if (task?.running) {
    if (!state.pendingAction) beginAction('connect', task.node_id);
    note(task.message || '正在切换出口');
    return;
  }
  if (!pending) {
    if (state.pendingAction?.type === 'connect') finishAction(state.pendingAction);
    return;
  }
  if (task?.id === pending.request_id) {
    state.connectionRequest = null;
    sessionStorage.removeItem('exitweave-connection-request');
    if (state.pendingAction?.type === 'connect') finishAction(state.pendingAction);
    note(task.message || '连接任务已完成', task.state !== 'succeeded');
    return;
  }
  // A successful status read proves that the panel is reachable again. Retry
  // only with the same ID so a lost response cannot start a second switch.
  if (pending.submitting) return;
  pending.submitting = true;
  try {
    const result = await post('/api/connect', { node_id: pending.node_id, slot: pending.slot, request_id: pending.request_id });
    if (result.connection_task && !result.connection_task.running && state.connectionRequest === pending) {
      await reconcileConnectionTask(result.connection_task);
    }
  } catch (error) {
    if (error.status >= 400 && error.status < 500) {
      state.connectionRequest = null;
      sessionStorage.removeItem('exitweave-connection-request');
      if (state.pendingAction?.type === 'connect') finishAction(state.pendingAction);
      note(error.message, true);
    }
  } finally {
    pending.submitting = false;
  }
}

async function connect(id) {
  if (state.connectionRequest) return;
  const action = beginAction('connect', id);
  if (!action) return;
  const slot = state.selectedSlot || 1;
  const pending = { node_id: id, slot, started_at: Date.now(), request_id: Date.now().toString(36) + '-'
    + Math.random().toString(36).slice(2) };
  state.connectionRequest = pending;
  sessionStorage.setItem('exitweave-connection-request', JSON.stringify(pending));
  pending.submitting = true;
  state.shown = false;
  state.credentialData = null;
  syncRevealButton();
  try {
    const result = await post('/api/connect', { node_id: id, slot, request_id: pending.request_id });
    if (result.connection_task && !result.connection_task.running) {
      await reconcileConnectionTask(result.connection_task);
    } else {
      note(result.connection_task?.message || '连接任务已接收，正在等待切换结果。');
    }
  } catch (error) {
    if (error.status >= 400 && error.status < 500) {
      state.connectionRequest = null;
      sessionStorage.removeItem('exitweave-connection-request');
      note(error.message, true);
    } else {
      note('连接请求的响应中断，面板会继续查询后台任务结果。');
    }
  } finally {
    pending.submitting = false;
    if (!state.connectionRequest) finishAction(action);
  }
}

$('token-form').onsubmit = async (event) => {
  event.preventDefault();
  state.token = $('token-input').value.trim();
  try {
    const data = await req('/api/status');
    sessionStorage.setItem('exitweave-token', state.token);
    $('token-dialog').close();
    $('token-input').value = '';
    render(data);
  } catch (error) {
    $('login-error').textContent = error.message;
  }
};

let routingMode = 'auto'; let routingIpType = 'all';
const routingDescs = {auto:'ℹ️ 自动配置：全自动测试并选择最佳 IP。当前节点没有失效时不再更换 IP；失效时立刻自动漂移到其他最快的可用节点。',favorites:'ℹ️ 仅用收藏：只连接 ☆ 收藏的节点。所有收藏都不可用时，代理会中断，不会回退到未收藏节点。',fixed_region:'ℹ️ 固定地区：只连接所选国家的节点，失效时只在该国内切换。该国节点均不可用时，代理会中断。',fixed_ip:'ℹ️ 固定 IP：锁定当前节点，不自动切换。节点失效时会尝试重连同一节点，适合需要固定出口 IP 的场景。'};
function renderRouting() {
  document.querySelectorAll('#routing-cards button').forEach((b) => b.classList.toggle('active', b.dataset.mode === routingMode));
  $('routing-country-group').classList.toggle('hidden', routingMode !== 'fixed_region');
  $('routing-desc').textContent = routingDescs[routingMode] || '';
  document.querySelectorAll('#routing-ip-cards button').forEach((b) => b.classList.toggle('active', b.dataset.ip === routingIpType));
}
document.querySelectorAll('#routing-cards button').forEach((b) => { b.onclick = () => { routingMode = b.dataset.mode; renderRouting(); }; });
document.querySelectorAll('#routing-ip-cards button').forEach((b) => { b.onclick = () => { routingIpType = b.dataset.ip; renderRouting(); }; });
let routingSlot = 1;
function loadRoutingSlot(slot) {
  routingSlot = slot;
  const r = slotSettings(state.data, slot);
  routingMode = r.mode || 'auto'; routingIpType = r.ip_type || 'all';
  $('routing-residential').checked = !!r.residential_only;
  const entry = (state.data?.slots || []).find((x) => x.slot === slot);
  $('routing-current').textContent = entry?.exit
    ? ('槽位 ' + slot + ' 当前出口：' + (entry.exit.country || '') + ' ' + (entry.exit.ip || ''))
    : '槽位 ' + slot + ' 当前出口：未连接';
  const counts = state.data?.country_counts || {};
  $('routing-country').innerHTML = Object.entries(counts).sort((a,b)=>b[1].count-a[1].count).map(([code,v]) => '<option value="' + code + '">' + v.country + ' (' + v.count + ')</option>').join('');
  if (r.force_country) $('routing-country').value = r.force_country;
  renderRouting();
}
$('routing-slot').onchange = (event) => loadRoutingSlot(Number(event.target.value));
$('open-routing-button').onclick = () => {
  closeUtilityMenu();
  const enabled = state.data?.enabled_slots || 1;
  $('routing-slot').innerHTML = Array.from({length: enabled}, (_, i) =>
    '<option value="' + (i + 1) + '">槽位 ' + (i + 1) + '</option>').join('');
  $('routing-slot').value = String(state.selectedSlot || 1);
  loadRoutingSlot(state.selectedSlot || 1);
  $('routing-dialog').showModal();
};
$('routing-save').onclick = async () => {
  const slot = routingSlot;
  const entry = (state.data?.slots || []).find((x) => x.slot === slot);
  const payload = {slot, mode: routingMode, force_country: $('routing-country').value,
    ip_type: routingIpType, residential_only: $('routing-residential').checked};
  const optimistic = {...payload,
    fixed_node_id: routingMode === 'fixed_ip'
      ? (entry?.exit?.node_id || slotSettings(state.data, slot).fixed_node_id || '')
      : slotSettings(state.data, slot).fixed_node_id};
  pendingSlotSettings.set(slot, optimistic);
  if (state.data) {
    state.data.slot_settings = state.data.slot_settings || {};
    state.data.slot_settings[String(slot)] = {...slotSettings(state.data, slot), ...optimistic};
    if (entry) entry.settings = {...entry.settings, ...optimistic};
    if (slot === 1 && state.data.routing) state.data.routing = {...state.data.routing, ...optimistic};
  }
  nodePage = 1;
  $('routing-dialog').close(); note('槽位 ' + slot + ' 代理设置已保存');
  if (slot === state.selectedSlot) {
    $('residential-toggle').checked = payload.residential_only;
    renderRows();
  }
  try { await post('/api/routing', payload); await refresh(); }
  catch (e) { note('保存失败：' + e.message, true); await refresh(); }
  finally { pendingSlotSettings.delete(slot); }
};
$('add-node-button').onclick = () => $('add-node-dialog').showModal();
$('add-node-save').onclick = addNode;
$('refresh-button').onclick = async () => {
  const action = beginAction('refresh');
  if (!action) return;
  try {
    note('正在刷新节点…');
    await post('/api/refresh');
    await refresh();
    note('节点刷新完成');
  } catch (error) {
    note(error.message, true);
  } finally {
    finishAction(action);
  }
};

$('disconnect-button').onclick = async () => {
  const action = beginAction('disconnect');
  if (!action) return;
  try {
    if (state.data) { state.data.exit = null; state.data.connected_slots = 0;
      (state.data.slots || []).forEach((x) => { x.exit = null; }); renderSlots(state.data); renderExitRow(state.data); }
    renderRows(); note('全部出口已断开');
    await post('/api/disconnect');
    refresh();
  } catch (error) {
    note(error.message, true);
  } finally {
    finishAction(action);
  }
};

$('residential-toggle').onchange = async (event) => {
  const slot = state.selectedSlot || 1;
  const checked = event.target.checked;
  pendingSlotSettings.set(slot, {residential_only: checked});
  if (state.data) {
    state.data.slot_settings = state.data.slot_settings || {};
    state.data.slot_settings[String(slot)] = {...slotSettings(state.data, slot), residential_only: checked};
    const entry = (state.data.slots || []).find((x) => x.slot === slot);
    if (entry) entry.settings = {...entry.settings, residential_only: checked};
  }
  nodePage = 1; renderRows();
  try {
    await post('/api/settings', { residential_only: checked, slot });
    await refresh();
  } catch (error) {
    note(error.message, true); await refresh();
  } finally { pendingSlotSettings.delete(slot); }
};

['search-input', 'type-filter', 'country-filter', 'risk-filter'].forEach((id) => {
  $(id).addEventListener(id === 'search-input' ? 'input' : 'change', () => { nodePage = 1; renderRows(); });
});
$('fav-filter').onclick = () => {
  state.favOnly = !state.favOnly;
  $('fav-filter').textContent = state.favOnly ? '★ 已收藏' : '☆ 已收藏';
  $('fav-filter').classList.toggle('faved', !!state.favOnly);
  nodePage = 1; renderRows();
};

// SOCKS5 row button: only toggles the address credentials, no dialog.
// Slot switches keep state.shown; renderExitRow re-masks/reveals per slot.
async function toggleCredentials() {
  if (state.shown) {
    state.shown = false;
    syncRevealButton();
    if (state.data) renderExitRow(state.data);
    return;
  }
  state.shown = true;
  syncRevealButton();
  if (state.data) renderExitRow(state.data);
  if (state.credentialData) return;
  try {
    state.credentialData = await post('/api/credentials');
    if (state.shown && state.data) renderExitRow(state.data);
  } catch (error) {
    state.shown = false;
    syncRevealButton();
    if (state.data) renderExitRow(state.data);
    note(error.message, true);
  }
}

async function openCredentials(event) {
  // Open instantly; cached credentials render now, fresh ones replace them.
  openUtilityDialog('credentials-dialog', event.currentTarget);
  if (state.credentialData) renderProtocolLinks(state.credentialData);
  else $('protocol-links').innerHTML = '<p class="quiet">正在读取凭据…</p>';
  try {
    const credentials = await post('/api/credentials');
    state.credentialData = credentials;
    if (state.shown && state.data) renderExitRow(state.data);
    renderProtocolLinks(credentials);
  } catch (error) {
    $('protocol-links').innerHTML = '<p class="quiet">' + esc(error.message) + '</p>';
    note(error.message, true);
  }
}
$('reveal-button').onclick = toggleCredentials;
$('subscription-button').onclick = openCredentials;

$('credentials-dialog').addEventListener('click', (event) => {
  const dialog = $('credentials-dialog');
  if (event.target !== dialog) return;
  const rect = dialog.getBoundingClientRect();
  if (event.clientX < rect.left || event.clientX > rect.right
      || event.clientY < rect.top || event.clientY > rect.bottom) dialog.close();
});

function renderProtocolLinks(credentials) {
  const container = $('protocol-links');
  if (!credentials.protocol_available || !credentials.slots?.length) {
    container.innerHTML = '<p class="quiet">' + esc(credentials.protocol_error || '加密协议暂不可用') + '</p>';
    return;
  }
  const names = { vless: 'VLESS', vmess: 'VMess', trojan: 'Trojan', socks5: 'SOCKS5' };
  const clients = credentials.subscription_clients
    || { v2ray: credentials.subscription_urls || { vless: credentials.subscription_url || '' } };
  const clientLabels = {
    v2ray: 'v2rayN / v2rayNG / Shadowrocket', clash: 'Clash / Mihomo',
    'sing-box': 'sing-box', surge: 'Surge',
  };
  const subGroups = Object.entries(clientLabels)
    .filter(([client]) => clients[client])
    .map(([client, label]) => {
      const rows = Object.entries(names).map(([kind, kindLabel]) => (
        '<div class="protocol-link-row"><span>' + kindLabel + '</span><code>'
        + esc(clients[client][kind] || '') + '</code><button class="button secondary subscription-copy" data-client="'
        + client + '" data-kind="' + kind + '">复制</button></div>')).join('');
      return '<div class="protocol-slot"><h4>' + label + ' 订阅</h4>' + rows + '</div>';
    }).join('');
  const groups = credentials.slots.map((entry) => {
    const rows = Object.entries(entry.links || {}).map(([kind, link]) => (
      '<div class="protocol-link-row"><span>' + esc(names[kind] || kind) + '</span><code>'
      + esc(link) + '</code><button class="button secondary protocol-copy" data-slot="' + entry.slot
      + '" data-kind="' + esc(kind) + '">复制</button></div>'
    )).join('');
    return '<div class="protocol-slot"><h4>槽位 ' + entry.slot + ' · ' + esc(entry.label || '')
      + ' · SOCKS5 ' + entry.port + '</h4>' + rows + '</div>';
  }).join('');
  container.innerHTML = subGroups
    + '<p class="quiet">每条订阅链接只含一种协议，包含各已连接槽位的出口节点，名称为国家 IP-协议。按你用的客户端选对应分组。</p>'
    + '<h3>协议链接（按槽位）</h3>' + groups;
  container.querySelectorAll('.protocol-copy').forEach((button) => {
    button.onclick = () => {
      const entry = credentials.slots.find((x) => x.slot === Number(button.dataset.slot));
      copyText(entry?.links?.[button.dataset.kind], '协议链接已复制');
    };
  });
  container.querySelectorAll('.subscription-copy').forEach((button) => {
    button.onclick = () => copyText(
      clients[button.dataset.client]?.[button.dataset.kind], '订阅链接已复制');
  });
}

async function testNode(nodeId) {
  state.testingNodeId = nodeId;
  renderRows();
  try {
    await post('/api/test-node', { node_id: nodeId });
    note('正在测试节点可用性，约 12 秒出结果');
  } catch (error) {
    state.testingNodeId = null;
    note('测试失败：' + error.message, true);
    renderRows();
  }
}

async function addNode() {
  const payload = {name: $('add-node-name').value, country: $('add-node-country').value, config: $('add-node-config').value};
  $('add-node-dialog').close(); $('add-node-config').value = ''; note('正在添加节点…');
  try {
    await post('/api/add-node', payload);
    note('节点已添加');
    refresh();
  } catch (error) {
    note('添加失败：' + error.message, true);
  }
}

async function deleteNode(nodeId) {
  pendingDelete.add(nodeId);
  state.nodes = state.nodes.filter((n) => n.id !== nodeId);
  renderRows();
  try {
    await post('/api/delete-node', { node_id: nodeId });
    note('节点已删除');
    await refresh();
    pendingDelete.delete(nodeId);
  } catch (error) {
    note('删除失败：' + error.message, true);
  }
}

async function copyText(value, success) {
  try {
    try {
      await navigator.clipboard.writeText(value);
    } catch {
      // Panel is served over plain HTTP, where the async clipboard API
      // is unavailable outside localhost; fall back to execCommand.
      const fallback = document.createElement('textarea');
      fallback.value = value;
      fallback.setAttribute('readonly', '');
      fallback.style.position = 'fixed';
      fallback.style.left = '-9999px';
      document.body.appendChild(fallback);
      fallback.select();
      const copied = document.execCommand('copy');
      fallback.remove();
      if (!copied) throw Error('clipboard copy unavailable');
    }
    note(success);
  } catch {
    note('复制失败，请手动选择链接', true);
  }
}

$('copy-button').onclick = async () => {
  const slot = state.selectedSlot || 1;
  if (!state.shown
      || !(state.credentialData?.slots || []).some((x) => x.slot === slot)) {
    note(selectedSlotEntry(state.data)?.exit
      ? '请先显示凭据再复制' : '槽位 ' + slot + ' 未连接，没有可复制的地址', true);
    return;
  }
  try {
    const address = $('proxy-url').textContent;
    try {
      await navigator.clipboard.writeText(address);
    } catch {
      const fallback = document.createElement('textarea');
      fallback.value = address;
      fallback.setAttribute('readonly', '');
      fallback.style.position = 'fixed';
      fallback.style.left = '-9999px';
      document.body.appendChild(fallback);
      fallback.select();
      const copied = document.execCommand('copy');
      fallback.remove();
      if (!copied) throw Error('clipboard copy unavailable');
    }
    note('SOCKS5 地址已复制到剪贴板');
  } catch {
    note('复制失败，请手动选择地址', true);
  }
};

$('update-check-button').onclick = checkUpdate;
$('update-apply-button').onclick = applyUpdate;

$('utility-menu-button').onclick = (event) => {
  event.stopPropagation();
  const button = $('utility-menu-button');
  const menu = $('utility-menu-list');
  const isOpen = !menu.classList.contains('hidden');
  if (isOpen) closeUtilityMenu(true);
  else {
    menu.classList.remove('hidden');
    button.setAttribute('aria-expanded', 'true');
    menu.querySelector('[role="menuitem"]').focus();
  }
};

$('open-logs-button').onclick = (event) => openUtilityDialog('logs-dialog', event.currentTarget);
$('open-update-button').onclick = (event) => openUtilityDialog('update-dialog', event.currentTarget);
$('open-proxy-button').onclick = (event) => {
  const settings = state.data?.proxy_settings || {};
  $('proxy-remote-enabled').checked = !!settings.remote_enabled;
  $('proxy-restrict-sources').checked = !!settings.restrict_sources;
  $('protocol-domain').value = state.data?.protocol_settings?.domain || '';
  const protocolStatus = state.data?.protocol_status || {};
  $('protocol-settings-status').textContent = protocolStatus.available
    ? '协议服务正在运行' : protocolStatus.error || '填入域名并申请 HTTPS 证书后启用。';
  const pageHost = window.location.hostname;
  $('proxy-public-host').value = settings.public_host
    || (pageHost === 'localhost' || pageHost === '127.0.0.1' || pageHost.includes(':') ? '' : pageHost);
  $('proxy-allowed-sources').value = (settings.allowed_sources || []).join('\n');
  $('proxy-settings-error').textContent = '';
  $('proxy-client-ip').textContent = state.data?.client_ip || '未知';
  openUtilityDialog('proxy-dialog', event.currentTarget);
};
$('proxy-use-client-ip').onclick = () => {
  const address = state.data?.client_ip;
  if (!address || address.includes(':') || address.startsWith('127.')) {
    $('proxy-settings-error').textContent = '无法获取可用的公网 IPv4，请手动填写连接设备的公网 IPv4。';
    return;
  }
  $('proxy-allowed-sources').value = address + '/32';
  $('proxy-settings-error').textContent = '';
};
$('proxy-settings-form').onsubmit = async (event) => {
  event.preventDefault();
  const action = beginAction('proxy-settings');
  if (!action) return;
  const button = $('proxy-save-button');
  button.disabled = true;
  button.textContent = '正在保存…';
  $('proxy-settings-error').textContent = '';
  const proxyPayload = {
      remote_enabled: $('proxy-remote-enabled').checked,
      public_host: $('proxy-public-host').value.trim(),
      allowed_sources: $('proxy-allowed-sources').value.trim(),
      restrict_sources: $('proxy-restrict-sources').checked,
    };
  $('proxy-dialog').close(); note('代理设置已保存，当前出口已断开。请重新选择节点连接。');
  try {
    await post('/api/proxy/settings', proxyPayload);
    state.shown = false;
    state.credentialData = null;
    syncRevealButton();
    if (state.data) renderExitRow(state.data);
    refresh();
  } catch (error) {
    $('proxy-settings-error').textContent = error.message;
  } finally {
    button.disabled = false;
    button.textContent = '保存设置';
    finishAction(action);
  }
};
$('protocol-domain-save').onclick = async () => {
  const button = $('protocol-domain-save');
  button.disabled = true;
  $('protocol-settings-status').textContent = '域名已保存。确认 DNS 的 A 记录已经指向 VPS，再申请证书。';
  try {
    await post('/api/protocol/settings', { domain: $('protocol-domain').value.trim() });
    refresh();
  } catch (error) {
    $('protocol-settings-status').textContent = error.message;
  } finally {
    button.disabled = false;
  }
};
$('protocol-certificate-button').onclick = async () => {
  const button = $('protocol-certificate-button');
  button.disabled = true;
  button.textContent = '正在申请…';
  try {
    await post('/api/protocol/certificate');
    await refresh();
    $('protocol-settings-status').textContent = '证书已申请。连接 VPN 节点后即可使用协议和订阅。';
  } catch (error) {
    $('protocol-settings-status').textContent = error.message;
  } finally {
    button.disabled = false;
    button.textContent = '申请 HTTPS 证书';
  }
};
document.querySelectorAll('[data-close-dialog]').forEach((button) => {
  button.onclick = () => $(button.dataset.closeDialog).close();
});
document.querySelectorAll('.utility-dialog').forEach((dialog) => {
  dialog.addEventListener('close', () => {
    const opener = state.dialogOpener;
    state.dialogOpener = null;
    if (opener && document.contains(opener)) opener.focus();
  });
});
document.addEventListener('click', (event) => {
  if (!event.target.closest('.utility-menu')) closeUtilityMenu();
});
document.addEventListener('keydown', (event) => {
  if (event.key === 'Escape' && !$('utility-menu-list').classList.contains('hidden')) {
    closeUtilityMenu(true);
  }
});

if (state.token) refresh();
else login();
setInterval(refresh, 1000);

function renderSlots(data) {
  const slots = (data.slots || []).filter((s) => s.enabled);
  const enabled = data.enabled_slots || 1;
  const max = data.max_slots || 10;
  $('slots-summary').textContent = '已连接 ' + (data.connected_slots || 0) + ' / 启用 ' + enabled + ' / 共 ' + max;
  const select = $('enabled-slots');
  if (select.options.length !== max) {
    select.innerHTML = Array.from({length: max}, (_, i) =>
      '<option value="' + (i + 1) + '">' + (i + 1) + ' 个</option>').join('');
  }
  if (!state.pendingSlots) select.value = String(enabled);
  const connectSelect = $('connect-slot');
  connectSelect.innerHTML = slots.map((s) =>
    '<option value="' + s.slot + '">槽位 ' + s.slot + (s.exit ? '（已连接，切换）' : '（空）') + '</option>').join('');
  connectSelect.value = String(state.selectedSlot || 1);
  const tabs = $('slot-tabs');
  if (tabs) {
    tabs.innerHTML = slots.map((s) => '<button type="button" role="tab" class="slot-tab'
      + (s.slot === state.selectedSlot ? ' active' : '') + '" data-slot="' + s.slot
      + '" aria-selected="' + (s.slot === state.selectedSlot) + '">槽位 ' + s.slot
      + '<small>' + esc(s.exit ? ((s.exit.country || '') + ' ' + (s.exit.ip || '')) : '空') + '</small></button>').join('');
    tabs.querySelectorAll('.slot-tab').forEach((button) => {
      button.onclick = () => selectSlot(Number(button.dataset.slot));
    });
  }
  $('slot-cards').innerHTML = slots.map((s) => {
    const exit = s.exit;
    return '<div class="slot-card' + (exit ? ' connected' : '') + (s.slot === state.selectedSlot ? ' selected' : '') + '" data-slot="' + s.slot + '" role="button" tabindex="0" aria-pressed="' + (s.slot === state.selectedSlot) + '"><span class="label">槽位 ' + s.slot
      + ' · SOCKS5 ' + s.socks_port + '</span><b>' + esc(exit ? (exit.hostname || '已连接') : '未连接') + '</b>'
      + '<small>' + esc(exit ? ((exit.country || '') + ' ' + (exit.ip || '')) : '从节点列表连接，或选槽位后连接') + '</small>'
      + '<small>状态：' + esc(exit ? s.status : '空闲') + ' · 预备 ' + (s.standby_node_ids || []).length + '/3</small>'
      + '<small>设置：' + esc(({auto:'自动',favorites:'仅收藏',fixed_ip:'固定IP',fixed_region:'固定地区'})[s.settings?.mode] || '自动')
      + (s.settings?.force_country ? ' ' + esc(s.settings.force_country) : '')
      + ' · ' + esc(({all:'所有IP',residential:'住宅IP',hosting:'机房IP'})[s.settings?.ip_type] || '所有IP')
      + (s.settings?.residential_only ? ' · 仅家宽' : '') + '</small>'
      + (exit ? '<button class="button danger small slot-disconnect" data-slot="' + s.slot + '">断开槽位 ' + s.slot + '</button>' : '')
      + '</div>';
  }).join('');
  document.querySelectorAll('.slot-disconnect').forEach((button) => {
    button.onclick = (event) => {
      event.stopPropagation();
      disconnectSlot(Number(button.dataset.slot));
    };
  });
  document.querySelectorAll('.slot-card').forEach((card) => {
    card.onclick = () => selectSlot(Number(card.dataset.slot));
    card.onkeydown = (event) => {
      if (event.key === 'Enter' || event.key === ' ') {
        event.preventDefault();
        selectSlot(Number(card.dataset.slot));
      }
    };
  });
}

async function disconnectSlot(slot) {
  if (state.data?.slots) {
    const entry = state.data.slots.find((s) => s.slot === slot);
    if (entry) { entry.exit = null; entry.status = 'down'; }
    state.data.connected_slots = state.data.slots.filter((s) => s.exit).length;
    if (!state.data.connected_slots) state.data.exit = null;
    renderSlots(state.data); renderExitRow(state.data); renderRows(); note('槽位 ' + slot + ' 已断开');
  }
  try { await post('/api/disconnect', {slot}); refresh(); }
  catch (error) { note(error.message, true); refresh(); }
}

$('connect-slot').onchange = (event) => selectSlot(Number(event.target.value));
$('enabled-slots').onchange = async (event) => {
  const count = Number(event.target.value);
  state.pendingSlots = count;
  if (state.data) {
    state.data.enabled_slots = count;
    state.data.slots = (state.data.slots || []).map((s) => ({...s, enabled: s.slot <= count, exit: s.slot <= count ? s.exit : null}));
    renderSlots(state.data);
  }
  note('启用槽位数已设为 ' + count);
  try { await post('/api/slots', {enabled_slots: count}); }
  catch (error) { note('保存失败：' + error.message, true); }
  finally { state.pendingSlots = null; refresh(); }
};
