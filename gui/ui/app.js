const { invoke } = window.__TAURI__.core;
const $ = id => document.getElementById(id);

/* which element each tab shows; the site view doubles as step 2 of the setup */
const VIEWS = {
  home: 'view-home',
  site: 'step-folder',
  access: 'view-access',
  log: 'view-log',
  settings: 'view-settings',
};

/* measured on a laptop core; only used to tell seconds from days */
const KEYS_PER_CORE = 200000;
const PASS_MIN = 8;
const TOAST_MS = 2600;

const ui = {
  view: null,
  live: { phase: 'stopped', percent: 0, mirror: null, error: null, since: null, tag: null },
  hits: 0,
  events: 0,
  activity: [],
  searching: false,
  report: null,
  /* an invite key just made: shown until the view is left, then gone */
  fresh: null,
  filled: false,
  tab: 'home',
  /* set while the first-run steps are on screen, so going online does not yank them away */
  setup: false,
};

function show(id, on) {
  $(id).hidden = !on;
}

let toastTimer = 0;

function toast(text) {
  $('toast').textContent = text;
  show('toast', true);
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => show('toast', false), TOAST_MS);
}

function span(secs) {
  if (secs < 2) return 'すぐに終わります';
  if (secs < 120) return `平均で ${Math.round(secs)} 秒ほどかかります`;
  if (secs < 7200) return `平均で ${Math.round(secs / 60)} 分ほどかかります`;
  if (secs < 172800) return `平均で ${Math.round(secs / 3600)} 時間ほどかかります`;
  if (secs < 63072000) return `平均で ${Math.round(secs / 86400)} 日ほどかかります`;
  return `平均で ${Math.round(secs / 31536000).toLocaleString('ja-JP')} 年ほどかかります`;
}

function size(bytes) {
  if (bytes < 1024) return `${bytes} バイト`;
  if (bytes < 1048576) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / 1048576).toFixed(1)} MB`;
}

/* The first-run steps, the lock, or the everyday view. */
function mode() {
  const view = ui.view;
  if (view.has_keys && !view.unlocked) return 'lock';
  if (!view.has_keys || !view.settings.onboarded) ui.setup = true;
  return ui.setup ? 'setup' : 'main';
}

function renderMode() {
  const now = mode();
  document.body.dataset.mode = now;
  show('view-lock', now === 'lock');
  show('lock-live', ui.live.phase !== 'stopped');
  $('reset-label').textContent = resetLabel();
  show('step-address', now === 'setup');
  show('step-publish', now === 'setup');
  show('tabs', now === 'main');
  show('bar', now === 'main');
  Object.entries(VIEWS).forEach(([tab, id]) => {
    show(id, now === 'main' ? ui.tab === tab : now === 'setup' && tab === 'site');
  });
  document.querySelectorAll('#tabs .tab').forEach(tab => {
    tab.setAttribute('aria-current', String(tab.dataset.tab === ui.tab));
  });
}

function renderAddress() {
  const { view, searching } = ui;
  $('step-address').classList.toggle('done', view.unlocked);
  show('create-form', !view.has_keys && !searching);
  show('searching', searching);
  show('address-done', view.has_keys && view.unlocked);
  $('home-path').textContent = view.home;
}

function render() {
  if (!ui.view) return;
  renderMode();
  renderRail();
  renderAddress();
  renderSite();
  renderPublishStep();
  renderHome();
  renderAccess();
  renderBar();
}

function resetLabel() {
  const word = (ui.view.address || 'reset').slice(0, 6);
  return `確認のため「${word}」と入力`;
}

/* After an erase the app is as new: nothing typed or checked before applies any more. */
function forget() {
  Object.assign(ui, { filled: false, report: null, fresh: null, tab: 'home', activity: [] });
  $('forgot').open = false;
}

async function refresh() {
  const had = ui.view && ui.view.has_keys;
  ui.view = await invoke('overview');
  if (had && !ui.view.has_keys) forget();
  render();
}

async function tick() {
  const pulse = await invoke('pulse');
  const changed = JSON.stringify(pulse.live) !== JSON.stringify(ui.live) || pulse.hits !== ui.hits;
  const news = pulse.events !== ui.events;
  /* going online or stopping also changes what the overview says */
  const phased = pulse.live.phase !== ui.live.phase;
  Object.assign(ui, { live: pulse.live, hits: pulse.hits, events: pulse.events });
  $('tries').textContent = pulse.tries.toLocaleString('ja-JP');
  $('stat-uptime').textContent = elapsed(ui.live.since);
  if (news) ui.activity = await invoke('activity');
  if (phased) await refresh();
  else if (changed || news) render();
}

/* Runs one command, with the section's buttons off until it settles. */
async function act(section, errorId, job) {
  const controls = $(section).querySelectorAll('button:not(#cancel), input');
  $(errorId).textContent = '';
  controls.forEach(c => (c.disabled = true));
  $(section).classList.add('busy');
  try {
    await job();
  } catch (e) {
    $(errorId).textContent = String(e);
  }
  $(section).classList.remove('busy');
  controls.forEach(c => (c.disabled = false));
  await refresh();
}

async function copy(text, sourceId) {
  try {
    await navigator.clipboard.writeText(text);
    toast('コピーしました');
  } catch {
    /* some webviews refuse clipboard access; selecting lets the user copy by hand */
    getSelection().selectAllChildren($(sourceId));
    toast('選択しました。Ctrl+C でコピーできます');
  }
}

function estimate() {
  const prefix = $('prefix').value;
  if (!/^[a-z2-7]*$/.test(prefix)) {
    $('estimate').textContent = '使えない文字があります。a〜z（小文字）と 2〜7 だけが使えます。';
    return;
  }
  const cores = Math.max(1, (navigator.hardwareConcurrency || 2) - 1);
  const secs = 32 ** prefix.length / (KEYS_PER_CORE * cores);
  $('estimate').textContent = prefix ? `${prefix.length} 文字: ${span(secs)}。` : '';
}

async function onCreate(event) {
  event.preventDefault();
  const [prefix, pass] = [$('prefix').value, $('pass').value];
  const problem =
    (!/^[a-z2-7]*$/.test(prefix) && '先頭の文字に使えるのは a〜z と 2〜7 だけです。') ||
    (pass.length < PASS_MIN && `パスフレーズは ${PASS_MIN} 文字以上にしてください。`) ||
    (pass !== $('pass-again').value && '2 つのパスフレーズが一致しません。');
  if (problem) {
    $('address-error').textContent = problem;
    return;
  }
  ui.searching = true;
  render();
  await act('step-address', 'address-error', () => invoke('create', { prefix, pass }));
  ui.searching = false;
  $('pass').value = $('pass-again').value = '';
  render();
}

/* Restoring uses the old passphrase once; adopting sets a new one, so it must match. */
async function onExisting(command) {
  const pass = $('pass').value;
  if (command === 'adopt' && pass !== $('pass-again').value) {
    $('address-error').textContent = '2 つのパスフレーズが一致しません。';
    return;
  }
  await act('step-address', 'address-error', () => invoke(command, { pass }));
  $('pass').value = $('pass-again').value = '';
}

async function onUnlock(event) {
  event.preventDefault();
  const pass = $('unlock-pass').value;
  await act('view-lock', 'lock-error', () => invoke('unlock', { pass }));
  $('unlock-pass').value = '';
  if (ui.view.unlocked) fillSettings();
}

async function onLock() {
  ui.fresh = null;
  await invoke('lock_keys');
  await refresh();
  $('unlock-pass').focus();
}
