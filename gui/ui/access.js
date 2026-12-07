/* The access view: who can open the site. */

const ACCESS_HEAD = {
  open: ['制限なし', 'アドレスを知っている人は、誰でもこのサイトを開けます。'],
  invites: ['招待制', '招待キーを持つ人だけが、このサイトに到達できます。'],
  phrase: ['閲覧パスワードつき', 'サイトを開くときに、ブラウザがパスワードの入力を求めます。'],
  both: [
    '招待制、閲覧パスワードつき',
    '招待キーを持つ人だけがサイトに到達でき、開くときにパスワードも求められます。',
  ],
};

const REPUBLISH_POLLS = 100;
const REPUBLISH_POLL_MS = 100;

function accessKind() {
  const access = ui.view.access;
  if (!access) return 'open';
  const invited = access.invites.length > 0;
  if (invited && access.phrase) return 'both';
  return invited ? 'invites' : access.phrase ? 'phrase' : 'open';
}

/* For the home view: what a visitor needs besides the address. */
function accessNote() {
  const notes = {
    open: '',
    invites: ' 招待キーを持つ人だけが開けます。',
    phrase: ' 開くときに閲覧パスワードを求められます。',
    both: ' 招待キーと閲覧パスワードの両方が必要です。',
  };
  return notes[accessKind()];
}

function inviteRow(name) {
  const row = document.createElement('li');
  const label = document.createElement('span');
  label.textContent = name;
  const revoke = document.createElement('button');
  revoke.className = 'btn small';
  revoke.type = 'button';
  revoke.textContent = '取り消す';
  revoke.addEventListener('click', () => onRevoke(name));
  row.append(label, revoke);
  return row;
}

function renderAccess() {
  const { view, live, fresh } = ui;
  const access = view.access;
  if (!access) return;
  const [title, lead] = ACCESS_HEAD[accessKind()];
  $('access-title').textContent = title;
  $('access-lead').textContent = lead;
  /* the invites tor was started with are not the ones on the list any more */
  show('access-pending', live.phase !== 'stopped' && live.tag !== access.tag);
  $('invites').replaceChildren(...access.invites.map(inviteRow));
  show('invite-fresh', Boolean(fresh));
  if (fresh) {
    $('invite-fresh-title').textContent = `${fresh.name} の招待キー`;
    $('invite-key').textContent = fresh.key;
  }
  $('phrase-state').textContent = access.phrase
    ? '閲覧パスワードは設定済みです。'
    : '閲覧パスワードは未設定です。';
  $('phrase-clear').disabled = !access.phrase;
}

async function onInvite(event) {
  event.preventDefault();
  const name = $('invite-name').value.trim();
  ui.fresh = null;
  await act('access-invites', 'invites-error', async () => {
    const key = await invoke('invite_add', { name });
    ui.fresh = { name, key };
    $('invite-name').value = '';
  });
  if (ui.fresh) $('invite-fresh').scrollIntoView({ block: 'nearest' });
}

async function onRevoke(name) {
  if (ui.fresh && ui.fresh.name === name) ui.fresh = null;
  await act('access-invites', 'invites-error', () => invoke('invite_revoke', { name }));
}

async function savePhrase(phrase, done) {
  $('phrase-note').textContent = '';
  await act('access-phrase', 'phrase-error', async () => {
    await invoke('set_phrase', { phrase });
    $('phrase-note').textContent = done;
    $('phrase').value = '';
  });
}

function onSetPhrase(event) {
  event.preventDefault();
  const phrase = $('phrase').value.trim();
  if (!phrase) {
    $('phrase-error').textContent = '閲覧パスワードを入力してください。';
    return undefined;
  }
  return savePhrase(
    phrase,
    '設定しました。このパスワードを、アクセスを許可する相手に伝えてください。',
  );
}

function onClearPhrase() {
  return savePhrase('', '解除しました。');
}

/* Invites reach tor only when the address is announced, so they need a fresh start. */
async function onRepublish() {
  await act('access-pending', 'invites-error', async () => {
    await invoke('stop');
    for (let i = 0; i < REPUBLISH_POLLS; i++) {
      if ((await invoke('pulse')).live.phase === 'stopped') break;
      await new Promise(done => setTimeout(done, REPUBLISH_POLL_MS));
    }
    await invoke('start');
  });
}
