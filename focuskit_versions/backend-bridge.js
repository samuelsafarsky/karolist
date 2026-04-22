(() => {
  const API_BASE = window.FOCUSKIT_API_BASE || 'http://localhost:8787';
  const APP_KEY = 'focuskit_neo_v1';
  const AUTH_KEY = 'focuskit_auth_v1';
  const KNOWN_KEY = 'fk_known_accounts';

  const q = (s) => document.querySelector(s);

  async function api(path, opts = {}) {
    const res = await fetch(`${API_BASE}${path}`, {
      credentials: 'include',
      headers: { 'Content-Type': 'application/json', ...(opts.headers || {}) },
      ...opts
    });
    const json = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(json.error || `HTTP ${res.status}`);
    return json;
  }

  function toast(msg) {
    const t = q('#toast');
    if (!t) return;
    t.textContent = msg;
    t.classList.add('on');
    clearTimeout(toast._t);
    toast._t = setTimeout(() => t.classList.remove('on'), 1600);
  }

  function loadKnown() {
    try { return JSON.parse(localStorage.getItem(KNOWN_KEY) || '[]'); } catch { return []; }
  }
  function saveKnown(arr) {
    localStorage.setItem(KNOWN_KEY, JSON.stringify(arr.slice(0, 10)));
  }
  function rememberAccount(user) {
    if (!user?.email) return;
    const list = loadKnown().filter(a => a.email !== user.email);
    list.unshift({ name: user.name || '', email: user.email });
    saveKnown(list);
  }

  function setLocalAuth(user) {
    const local = {
      currentUser: user.id,
      users: [{ id: user.id, name: user.name, email: user.email, bio: user.bio || '' }]
    };
    localStorage.setItem(AUTH_KEY, JSON.stringify(local));
    document.body.classList.remove('auth-lock');
    q('.auth-overlay')?.classList.remove('show');
  }

  async function pullState() {
    const { state } = await api('/api/state');
    if (state && window.FK) {
      window.FK.state = state;
      window.FK.renderAll();
      // Also update localStorage so it's consistent if the user reloads without network
      localStorage.setItem(APP_KEY, JSON.stringify(state));
    } else if (state) {
      localStorage.setItem(APP_KEY, JSON.stringify(state));
    }
  }

  let dirty = false;
  let syncTimer = null;
  async function pushState() {
    if (!dirty) return;
    dirty = false;
    try {
      const raw = localStorage.getItem(APP_KEY);
      if (!raw) return;
      await api('/api/state', { method: 'PUT', body: JSON.stringify({ state: JSON.parse(raw) }) });
    } catch (e) {
      dirty = true;
      console.warn('[focuskit-bridge] push failed', e?.message || e);
    }
  }

  function patchLocalStorageSync() {
    const nativeSet = localStorage.setItem.bind(localStorage);
    localStorage.setItem = function(key, value) {
      nativeSet(key, value);
      if (key === APP_KEY) {
        dirty = true;
        clearTimeout(syncTimer);
        syncTimer = setTimeout(pushState, 1200);
      }
    };
    setInterval(() => { void pushState(); }, 15000);
  }

  function createSecurePanel() {
    const style = document.createElement('style');
    style.textContent = `
      .secure-auth { position: fixed; inset: 0; z-index: 130; background: rgba(4,6,10,.84); display: none; place-items: center; padding: 14px; }
      .secure-auth.show { display: grid; }
      .secure-card { width: min(520px, 100%); background: #0b1018; border: 1px solid #2e384a; border-radius: 18px; padding: 16px; color: #eef2fb; }
      .secure-row { display: grid; grid-template-columns: 1fr 1fr; gap: 8px; }
      .secure-card input, .secure-card select { width: 100%; min-height: 42px; border-radius: 12px; border: 1px solid #334157; background: #111927; color: #eef2fb; padding: 9px 10px; }
      .secure-actions { display: flex; gap: 8px; flex-wrap: wrap; margin-top: 10px; }
      .secure-btn { border: 1px solid #34435a; background: rgba(255,255,255,.03); color: #eef2fb; border-radius: 999px; padding: 10px 14px; cursor: pointer; }
      .secure-btn.primary { background: #eef2fb; color: #0b111a; border-color: #fff; }
      .secure-note { color: #aeb8cb; margin-top: 8px; font-size: .9rem; }
    `;
    document.head.appendChild(style);

    const panel = document.createElement('div');
    panel.className = 'secure-auth';
    panel.id = 'secureAuthPanel';
    panel.innerHTML = `
      <div class="secure-card">
        <h3 style="margin:0 0 8px">Secure Cloud Account</h3>
        <p style="margin:0 0 10px;color:#aeb8cb">Prihlásenie je serverové (httpOnly session cookie).</p>
        <div class="secure-row">
          <input id="secName" placeholder="Name" />
          <input id="secEmail" placeholder="Email" />
        </div>
        <input id="secPass" type="password" placeholder="Password (min 10)" style="margin-top:8px" />
        <select id="secKnown" style="margin-top:8px"><option value="">Known accounts…</option></select>
        <div class="secure-actions">
          <button class="secure-btn primary" id="secLogin">Login</button>
          <button class="secure-btn" id="secRegister">Register</button>
          <button class="secure-btn" id="secLogout">Logout</button>
        </div>
        <div class="secure-note" id="secMsg"></div>
      </div>
    `;
    document.body.appendChild(panel);

    const topActions = q('.top-actions');
    if (topActions && !q('#secureOpenBtn')) {
      const b = document.createElement('button');
      b.className = 'icon-btn';
      b.id = 'secureOpenBtn';
      b.title = 'Secure account';
      b.textContent = '☁';
      topActions.prepend(b);
      b.addEventListener('click', () => {
        refreshKnown();
        panel.classList.toggle('show');
      });
    }

    function msg(v) { q('#secMsg').textContent = v; }
    function refreshKnown() {
      const sel = q('#secKnown');
      const known = loadKnown();
      sel.innerHTML = '<option value="">Known accounts…</option>' + known.map(a => `<option value="${a.email}">${a.name || a.email} (${a.email})</option>`).join('');
    }

    q('#secKnown')?.addEventListener('change', () => {
      const email = q('#secKnown').value;
      if (email) q('#secEmail').value = email;
    });

    q('#secRegister')?.addEventListener('click', async () => {
      const name = q('#secName').value.trim();
      const email = q('#secEmail').value.trim();
      const password = q('#secPass').value;
      try {
        const { user } = await api('/api/auth/register', { method: 'POST', body: JSON.stringify({ name, email, password }) });
        rememberAccount(user);
        setLocalAuth(user);
        await pullState();
        msg('Register OK');
        toast('Secure account ready');
        panel.classList.remove('show');
        location.reload();
      } catch (e) {
        msg(e.message);
      }
    });

    q('#secLogin')?.addEventListener('click', async () => {
      const email = q('#secEmail').value.trim();
      const password = q('#secPass').value;
      try {
        const { user } = await api('/api/auth/login', { method: 'POST', body: JSON.stringify({ email, password }) });
        rememberAccount(user);
        setLocalAuth(user);
        await pullState();
        msg('Login OK');
        toast('Secure login active');
        panel.classList.remove('show');
        location.reload();
      } catch (e) {
        msg(e.message);
      }
    });

    q('#secLogout')?.addEventListener('click', async () => {
      try { await api('/api/auth/logout', { method: 'POST' }); } catch {}
      localStorage.removeItem(AUTH_KEY);
      msg('Logged out');
      toast('Secure logout');
      location.reload();
    });

    return { panel, refreshKnown };
  }

  async function boot() {
    const ui = createSecurePanel();
    ui.refreshKnown();

    try {
      const { user } = await api('/api/auth/me');
      setLocalAuth(user);
      rememberAccount(user);
      await pullState();
      patchLocalStorageSync();
      toast('Connected to secure backend');
    } catch {
      ui.panel.classList.add('show');
    }
  }

  boot().catch((e) => console.warn('[focuskit-bridge] boot fail', e));
})();
