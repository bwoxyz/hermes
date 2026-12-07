/* The rail with the onion, the home view, and the bar that starts and stops the site. */

const TOR_HELP = {
  windows:
    'Tor が見つかりません。Tor Browser をデスクトップにインストールするか、Tor Expert Bundle を展開して、「設定」で tor.exe のパスを指定してください。',
  macos: 'Tor が見つかりません。ターミナルで brew install tor を実行してから、開き直してください。',
  linux:
    'Tor が見つかりません。ターミナルで sudo apt install tor を実行してから、開き直してください。',
};

const HEADLINE = {
  stopped: ['停止しています', '「公開する」を押すと、Tor に接続してサイトを公開します。'],
  connecting: ['Tor に接続しています', '初回は 1 分ほどかかります。'],
  announcing: [
    'Tor ネットワークに登録しています',
    'アドレスの記述子を Tor ネットワークに登録しています。まもなくアクセスできます。',
  ],
  online: ['公開されています', 'Tor Browser でアドレスを開くとアクセスできます。'],
};

const QR_QUIET = 4;

function stateText() {
  const { view, live } = ui;
  if (live.phase === 'online') return '公開中';
  if (live.phase === 'announcing') return 'ネットワークに登録中';
  if (live.phase === 'connecting') return `Tor に接続中（${live.percent}%）`;
  if (!view.has_keys) return 'アドレスがありません';
  if (!view.unlocked) return 'ロックされています';
  if (!view.bundle && !view.settings.proxy) return 'サイトがありません';
  return '停止中';
}

/* One line per layer of the diagram, from the core outwards. */
function layerText() {
  const { view, live } = ui;
  const st = view.settings;
  const keys = !view.has_keys ? 'なし' : view.unlocked ? '解除済み' : 'ロック中';
  const site = st.proxy
    ? `プロキシ ${st.upstream}`
    : view.bundle
      ? `${view.bundle.files} ファイル`
      : '未取り込み';
  const tor = { stopped: '未接続', connecting: `${live.percent}%` }[live.phase] || '接続済み';
  const out = { announcing: '登録中', online: '公開中' }[live.phase] || '未公開';
  return { keys, site, tor, live: out };
}

function addressRows(address) {
  const label = address.replace('.onion', '');
  const rows = [label.slice(0, 28), `${label.slice(28)}.onion`];
  return rows.map(text => {
    const row = document.createElement('span');
    row.textContent = text;
    return row;
  });
}

function renderRail() {
  const { view, live } = ui;
  const site = $('site');
  const linked = live.phase === 'announcing' || live.phase === 'online';
  site.dataset.keys = view.has_keys ? '1' : '0';
  site.dataset.bundle = view.bundle || view.settings.proxy ? '1' : '0';
  site.dataset.tor = linked || live.percent >= 100 ? '1' : '0';
  site.dataset.phase = live.phase;
  $('ring').setAttribute('stroke-dashoffset', String(100 - live.percent));
  Object.entries(layerText()).forEach(([layer, text]) => ($(`v-${layer}`).textContent = text));
  $('state').textContent = stateText();
  $('version').textContent = `v${view.version}`;
  show('closing-note', live.phase !== 'stopped');
  show('lock', view.unlocked);
  show('address', Boolean(view.address));
  $('address-text').replaceChildren(...(view.address ? addressRows(view.address) : []));
}

function elapsed(since) {
  if (!since) return '—';
  const mins = Math.floor((Date.now() - since) / 60000);
  if (mins < 1) return '1 分未満';
  if (mins < 60) return `${mins} 分`;
  const hours = Math.floor(mins / 60);
  return hours < 48 ? `${hours} 時間 ${mins % 60} 分` : `${Math.floor(hours / 24)} 日`;
}

function activityRow(entry) {
  const row = document.createElement('li');
  row.dataset.kind = entry.kind;
  const text = document.createElement('span');
  text.textContent = entry.text;
  const time = document.createElement('time');
  const at = new Date(entry.at);
  time.textContent = at.toLocaleTimeString('ja-JP', { hour: '2-digit', minute: '2-digit' });
  row.append(text, time);
  return row;
}

function renderHome() {
  const { view, live } = ui;
  const [title, lead] = HEADLINE[live.phase];
  const relay = view.settings.proxy && live.phase === 'online';
  const mirror = live.mirror ? `${live.mirror} のミラーとして公開しています。` : '';
  $('home-title').textContent = title;
  $('home-lead').textContent =
    mirror +
    lead +
    (live.phase === 'online' ? accessNote() : '') +
    (relay ? ' アプリが自分で外部に送る通信は Tor を通りません。' : '');
  if (live.error) $('home-error').textContent = live.error;
  $('stat-hits').textContent = ui.hits.toLocaleString('ja-JP');
  $('stat-uptime').textContent = elapsed(live.since);
  $('stat-files').textContent = view.bundle && !view.settings.proxy ? view.bundle.files : '—';
  $('stat-seq').textContent = view.bundle && !view.settings.proxy ? view.bundle.seq : '—';
  const rows = ui.activity.slice(-12).reverse().map(activityRow);
  $('activity').replaceChildren(...rows);
  show('activity-empty', rows.length === 0);
}

function barText() {
  const { view } = ui;
  const st = view.settings;
  if (!view.tor) return TOR_HELP[view.os] || TOR_HELP.linux;
  if (st.proxy) return `ローカルのアプリ（${st.upstream}）をプロキシします`;
  return st.source || 'サイトのフォルダが未選択です';
}

function renderBar() {
  const { view, live } = ui;
  const st = view.settings;
  const running = live.phase !== 'stopped';
  const ready = Boolean(view.bundle) || st.proxy;
  $('bar-text').textContent = barText();
  $('bar-text').classList.toggle('warn', !view.tor);
  show('bar-start', !running);
  show('bar-stop', running);
  /* once the site is up, bringing it up to date is the thing to do next */
  $('bar-update').classList.toggle('primary', live.phase === 'online');
  $('bar-start').disabled = !view.tor || !ready;
  /* relayed apps have nothing to take in; the app itself is the site */
  $('bar-update').disabled = st.proxy || !st.source;
}

/* Step 3 of the first run. Afterwards the bar does this job. */
function renderPublishStep() {
  const { view, live } = ui;
  const ready = view.unlocked && (Boolean(view.bundle) || view.settings.proxy);
  const running = live.phase !== 'stopped';
  const online = live.phase === 'online';
  $('step-publish').classList.toggle('idle', !ready);
  $('step-publish').classList.toggle('done', online);
  show('tor-missing', !view.tor);
  $('tor-missing').textContent = TOR_HELP[view.os] || TOR_HELP.linux;
  show('start', !running);
  show('stop', running && !online);
  show('go-home', online);
  $('start').disabled = !view.tor;
  $('publish-error').textContent = live.error || '';
  const notes = {
    stopped: '',
    connecting: HEADLINE.connecting[1],
    announcing: HEADLINE.announcing[1],
    online: '公開されました。Tor Browser で左のアドレスを開いて確かめてください。',
  };
  $('publish-note').textContent = notes[live.phase];
}

function onStart(section, errorId) {
  $('home-error').textContent = '';
  return act(section, errorId, () => invoke('start'));
}

function onStop(section, errorId) {
  return act(section, errorId, () => invoke('stop'));
}

function onGoHome() {
  ui.setup = false;
  ui.tab = 'home';
  fillSettings();
  render();
}

/* Draws the code as one path: a square per dark module, inside a light margin. */
async function onShowQr() {
  const { size: n, cells } = await invoke('qr');
  const squares = [];
  for (let i = 0; i < cells.length; i++) {
    if (cells[i] === '1')
      squares.push(`M${(i % n) + QR_QUIET} ${Math.floor(i / n) + QR_QUIET}h1v1h-1z`);
  }
  const svg = $('qr-svg');
  const path = document.createElementNS('http://www.w3.org/2000/svg', 'path');
  path.setAttribute('d', squares.join(''));
  svg.setAttribute('viewBox', `0 0 ${n + 2 * QR_QUIET} ${n + 2 * QR_QUIET}`);
  svg.replaceChildren(path);
  $('qr-dialog').showModal();
}
