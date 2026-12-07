/* Wires the controls to the functions in the other files, then starts the app. */

const LOCK_AFTER_MS = 15 * 60 * 1000;

let idleTimer = 0;

/* Forgets the keys after a quiet spell. A published site is not affected. */
function resetIdle() {
  clearTimeout(idleTimer);
  idleTimer = setTimeout(() => {
    if (ui.view && ui.view.unlocked) onLock();
  }, LOCK_AFTER_MS);
}

function on(id, type, handler) {
  $(id).addEventListener(type, handler);
}

function selectTab(tab) {
  ui.tab = tab;
  ui.fresh = null;
  document.querySelector('.views').scrollTop = 0;
  if (tab === 'settings') fillSettings();
  render();
  renderLog();
}

on('prefix', 'input', estimate);
on('create-form', 'submit', onCreate);
on('unlock-form', 'submit', onUnlock);
on('cancel', 'click', () => invoke('cancel_search'));
on('restore', 'click', () => onExisting('restore'));
on('adopt', 'click', () => onExisting('adopt'));
on('lock', 'click', onLock);
on('reset', 'click', () => onReset('reset-word', 'view-lock', 'lock-error'));
on('reset-2', 'click', () => onReset('reset-word-2', 'adv-reset', 'adv-reset-error'));
/* Enter in the confirmation field must not submit the unlock form around it */
on('reset-word', 'keydown', e => e.key === 'Enter' && e.preventDefault());
on('set-duress', 'click', onSetDuress);
on('clear-duress', 'click', onClearDuress);

on('mode-static', 'change', onMode);
on('mode-proxy', 'change', onMode);
on('save-mode', 'click', () => saveMode(true));
on('pick', 'click', onPick);
on('recheck', 'click', () => act('step-folder', 'folder-error', inspect));
on('save-site', 'click', onSaveSite);
on('force', 'change', renderReport);
on('build', 'click', onBuild);

on('start', 'click', () => onStart('step-publish', 'publish-error'));
on('stop', 'click', () => onStop('step-publish', 'publish-error'));
on('go-home', 'click', onGoHome);
on('bar-start', 'click', () => onStart('bar', 'home-error'));
on('bar-stop', 'click', () => onStop('bar', 'home-error'));
on('bar-update', 'click', onUpdate);

on('copy', 'click', () => copy(ui.view.address, 'address-text'));
on('show-qr', 'click', onShowQr);
on('qr-close', 'click', () => $('qr-dialog').close());

on('invite-form', 'submit', onInvite);
on('invite-copy', 'click', () => copy(ui.fresh.key, 'invite-key'));
on('phrase-form', 'submit', onSetPhrase);
on('phrase-clear', 'click', onClearPhrase);
on('republish', 'click', onRepublish);

on('copy-signer', 'click', () => copy(ui.view.signer, 'signer'));
on('backup', 'click', () => settle('keys', () => invoke('backup'), 'バックアップを保存しました。'));
on('rekey', 'click', onRekey);
on('pick-tor', 'click', () => onPickTor('pick_tor', '保存しました。'));
on('clear-tor', 'click', () => onPickTor('clear_tor', '自動で探すように戻しました。'));
on('export-tor', 'click', onExport);
on('log-copy', 'click', onLogCopy);

document.querySelectorAll('#tabs .tab').forEach(tab => {
  tab.addEventListener('click', () => selectTab(tab.dataset.tab));
});
document.querySelectorAll('input[name="log"]').forEach(radio => {
  radio.addEventListener('change', () => {
    $('log-text').textContent = '';
    renderLog();
  });
});
['pointerdown', 'keydown'].forEach(type => document.addEventListener(type, resetIdle));

refresh().then(() => {
  if (ui.view.unlocked) fillSettings();
});
/* Each round waits for the last, so a slow answer cannot pile calls up behind it. */
async function poll(job, ms) {
  try {
    await job();
  } catch (e) {
    console.error(e);
  }
  setTimeout(() => poll(job, ms), ms);
}

resetIdle();
poll(tick, 500);
poll(renderLog, 1000);
