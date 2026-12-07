/* The settings view and the log view. */

const LOG_EMPTY = {
  tor: 'ログはまだありません。公開を始めると、Tor の出力がここに流れます。',
  build: 'ログはまだありません。ビルドのコマンドを実行すると、その出力がここに出ます。',
};

function showTorPath() {
  $('tor-path').textContent = ui.view.settings.tor_bin || '自動';
}

/* The tor program is picked in a native dialog, so the window never names a path. */
async function onPickTor(command, done) {
  await settle('tor', () => invoke(command), done);
  showTorPath();
}

function fillSettings() {
  const { view } = ui;
  showTorPath();
  $('signer').textContent = view.signer || '';
  $('settings-home').textContent = view.home;
  $('reset-label-2').textContent = resetLabel();
  document.querySelectorAll('#view-settings .note, #view-settings .error').forEach(p => {
    p.textContent = '';
  });
}

/* Runs one command of a settings section and reports `done` when it went through. */
async function settle(name, job, done) {
  const note = $(`adv-${name}-note`);
  note.textContent = '';
  await act(`adv-${name}`, `adv-${name}-error`, async () => {
    if ((await job()) !== false) note.textContent = done;
  });
}

async function onRekey() {
  const [old, next] = [$('old-pass').value, $('new-pass').value];
  if (next !== $('new-pass-again').value) {
    $('adv-pass-error').textContent = '新しい 2 つのパスフレーズが一致しません。';
    return;
  }
  const done = '変更しました。以前に保存したバックアップは、前のパスフレーズのままです。';
  await settle('pass', () => invoke('rekey', { old, new: next }), done);
  $('old-pass').value = $('new-pass').value = $('new-pass-again').value = '';
}

async function onExport() {
  const pass = $('export-pass').value;
  const done = '選んだフォルダの中の hermes-onion-key にエクスポートしました。';
  await settle('danger', () => invoke('export_tor', { pass }), done);
  $('export-pass').value = '';
}

async function onSetDuress() {
  const [pass, word] = [$('duress-pass').value, $('duress-word').value];
  if (word !== $('duress-again').value) {
    $('adv-duress-error').textContent = '2 つのパスフレーズが一致しません。';
    return;
  }
  const done = '設定しました。パスフレーズを求められたところで入力すると、すべて消去されます。';
  await settle('duress', () => invoke('set_duress', { pass, word }), done);
  $('duress-pass').value = $('duress-word').value = $('duress-again').value = '';
}

async function onClearDuress() {
  const pass = $('duress-pass').value;
  await settle('duress', () => invoke('clear_duress', { pass }), '解除しました。');
  $('duress-pass').value = '';
}

/* Erasing needs the start of the address typed out, so a stray click cannot do it. */
async function onReset(inputId, section, errorId) {
  const word = $(inputId).value;
  await act(section, errorId, () => invoke('reset', { word }));
  if (!ui.view.has_keys) $(inputId).value = '';
}

function logKind() {
  return document.querySelector('input[name="log"]:checked').value;
}

/* Follows the end of the log unless the reader has scrolled up to look at something. */
async function renderLog() {
  if (ui.tab !== 'log' || document.body.dataset.mode !== 'main') return;
  const kind = logKind();
  const text = (await invoke('log', { kind })) || LOG_EMPTY[kind];
  const box = $('log-text');
  if (box.textContent === text) return;
  const follow = box.scrollTop + box.clientHeight >= box.scrollHeight - 24;
  box.textContent = text;
  if (follow) box.scrollTop = box.scrollHeight;
}

/* What a log can give away when pasted in public: addresses, relay names, account names. */
function masked(text) {
  const home = ui.view.home.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  return text
    .replace(new RegExp(home, 'g'), '[hermes]')
    .replace(/\b(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?\b/g, '[IP]')
    .replace(/\[[0-9a-fA-F:]*:[0-9a-fA-F:]+\](?::\d+)?/g, '[IP]')
    .replace(/\$?\b[0-9A-F]{40}\b(?:[~=]\w+)?/g, '[relay]')
    .replace(/\b[a-z2-7]{56}(?:\.onion)?\b/g, '[onion]')
    .replace(/([\\/](?:Users|home)[\\/])[^\\/\s]+/g, '$1[user]');
}

function onLogCopy() {
  return copy(masked($('log-text').textContent), 'log-text');
}
