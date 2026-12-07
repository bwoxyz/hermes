/* The site view: where the pages come from, and the check before they go out. */

const WHY = {
  'external-load':
    '外部のサイトからファイルを読み込みます。読者のブラウザではブロックされ、表示が崩れることがあります。',
  tracker: 'リンクのクリックを外部に通知する設定があります。',
  redirect: '外部のサイトへ自動で移動する設定があります。',
  'path-leak': 'このパソコンのパスやユーザー名が含まれています。',
  'opaque-format':
    '作成者や撮影場所の情報が残っている可能性があります。この形式は Hermes では除去できません。',
  'damaged-image': '画像が壊れていて、撮影情報を取り除けませんでした。',
  'no-index': 'トップページ（index.html）がありません。',
  'external-link': '外部のサイトへのリンクです。',
  'script-url': 'スクリプトの中に外部の URL があります。',
  'home-path': 'ユーザー名を含むパスの可能性があります。',
  'metadata-removed': '撮影場所などの情報を取り除きました。',
  'not-published': '公開しないファイルです。',
};

function finding(f) {
  const item = document.createElement('li');
  const where = document.createElement('span');
  where.className = 'where';
  where.textContent = f.line ? `${f.path}:${f.line}` : f.path;
  const why = document.createElement('span');
  why.textContent = WHY[f.code] || f.msg;
  const detail = document.createElement('span');
  detail.className = 'detail';
  detail.textContent = f.msg;
  item.append(where, why, detail);
  return item;
}

function renderReport() {
  const r = ui.report;
  show('report', Boolean(r));
  if (!r) return;
  const warns = r.findings.filter(f => f.level === 'warn');
  const notes = r.findings.filter(f => f.level === 'info');
  const head = `${r.files} 個のファイル（${size(r.bytes)}）`;
  $('report-summary').textContent = warns.length
    ? `${head}。警告 ${warns.length} 件。`
    : `${head}。警告はありません。`;
  $('warnings').replaceChildren(...warns.map(finding));
  $('notes-list').replaceChildren(...notes.map(finding));
  $('notes-summary').textContent = `情報 ${notes.length} 件`;
  show('warnings', warns.length > 0);
  show('notes', notes.length > 0);
  show('force-row', warns.length > 0);
  $('build').disabled = warns.length > 0 && !$('force').checked;
}

/* The saved settings fill the form once; after that the form belongs to the user. */
function fillSite() {
  const st = ui.view.settings;
  if (ui.filled) return;
  $('mode-static').checked = !st.proxy;
  $('mode-proxy').checked = st.proxy;
  $('upstream').value = st.upstream;
  $('build-cmd').value = st.build_cmd;
  $('out-dir').value = st.out_dir;
  $('build-setup').open = Boolean(st.build_cmd);
  ui.filled = true;
}

function renderSite() {
  const { view } = ui;
  const st = view.settings;
  fillSite();
  const relay = $('mode-proxy').checked;
  $('step-folder').classList.toggle('idle', !view.unlocked);
  $('step-folder').classList.toggle('done', Boolean(view.bundle) || st.proxy);
  show('folder-body', !relay);
  show('proxy-body', relay);
  $('picked').textContent = st.source || '';
  show('recheck', Boolean(st.source));
  renderReport();
  show('report', Boolean(ui.report) && !relay);
  show('bundle-done', Boolean(view.bundle) && !relay);
  if (view.bundle) {
    const b = view.bundle;
    $('bundle-done').textContent = `取り込み済み: ${b.files} 個のファイル（${b.seq} 回目）`;
  }
}

/* A change of method takes effect the next time the site is published. */
async function saveMode(proxy) {
  $('folder-note').textContent = '';
  await act('step-folder', 'folder-error', async () => {
    await invoke('save_mode', { proxy, upstream: $('upstream').value });
    const later = ui.live.phase !== 'stopped';
    $('folder-note').textContent = later
      ? '保存しました。公開し直すと反映されます。'
      : '保存しました。';
  });
}

function onMode() {
  const relay = $('mode-proxy').checked;
  const saved = ui.view.settings.proxy;
  renderSite();
  /* folder mode needs no further input, so picking it is the whole change */
  if (!relay && saved) saveMode(false);
}

async function inspect() {
  ui.report = null;
  $('force').checked = false;
  ui.report = await invoke('check');
}

async function onPick() {
  await act('step-folder', 'folder-error', async () => {
    if (await invoke('pick_folder')) await inspect();
  });
}

async function onSaveSite() {
  await act('step-folder', 'folder-error', async () => {
    const args = { buildCmd: $('build-cmd').value, outDir: $('out-dir').value };
    await invoke('save_site', args);
    /* folded away so the check result below is in view */
    $('build-setup').open = false;
    if ($('picked').textContent) await inspect();
  });
}

function staged(report) {
  const live = ui.live.phase !== 'stopped';
  toast(live ? `公開中のサイトを更新しました（${report.seq} 回目）` : '取り込みました');
}

async function onBuild() {
  await act('step-folder', 'folder-error', async () => {
    const report = await invoke('build', { force: $('force').checked });
    ui.report = report.seq === null ? report : null;
    if (report.seq !== null) staged(report);
  });
}

/*
 * The everyday path: build, check and put on air in one go. Anything that needs a
 * decision stops here and opens the site view with the findings.
 */
async function onUpdate() {
  await act('bar', 'folder-error', async () => {
    toast('検査しています');
    try {
      await inspect();
      if (ui.report.warns > 0) {
        ui.tab = 'site';
        toast('警告があります');
        return;
      }
      const report = await invoke('build', { force: false });
      ui.report = null;
      staged(report);
    } catch (e) {
      /* any failure explains itself in the site view, where its error line is */
      ui.tab = 'site';
      throw e;
    }
  });
}
