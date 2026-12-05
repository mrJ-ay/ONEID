/**
 * ONEID JavaScript SDK (Zero-Config OAuth2 + PKCE)
 * Usage:
 *   <script src="https://YOUR_ONEID_DOMAIN/oneid-sdk.js"></script>
 *   OneID.init({ clientId: 'my-app' });
 *   await OneID.handleCallback();
 *   const user = await OneID.getUser();
 */
(function (global) {
  let detectedBase = '';
  try {
    if (document.currentScript && document.currentScript.src) {
      detectedBase = new URL(document.currentScript.src).origin;
    }
  } catch (_) {}

  const STORAGE_TOKEN_KEY = 'oneid_sdk_token';
  const STORAGE_VERIFIER_KEY = 'oneid_pkce_verifier';
  const STORAGE_STATE_KEY = 'oneid_pkce_state';

  const config = {
    clientId: '',
    redirectUri: '',
    baseUrl: detectedBase || global.location.origin
  };

  function base64UrlEncode(bytes) {
    let bin = '';
    bytes.forEach((b) => { bin += String.fromCharCode(b); });
    return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }

  function randomString(byteLength) {
    const arr = new Uint8Array(byteLength);
    crypto.getRandomValues(arr);
    return base64UrlEncode(arr);
  }

  async function sha256Base64Url(text) {
    const data = new TextEncoder().encode(text);
    const hash = await crypto.subtle.digest('SHA-256', data);
    return base64UrlEncode(new Uint8Array(hash));
  }

  const OneID = {
    init(opts = {}) {
      if (opts.clientId) config.clientId = String(opts.clientId).trim();
      if (opts.baseUrl) config.baseUrl = String(opts.baseUrl).replace(/\/$/, '');
      config.redirectUri = opts.redirectUri
        ? String(opts.redirectUri)
        : global.location.origin + global.location.pathname;
      return OneID;
    },

    getToken() {
      return localStorage.getItem(STORAGE_TOKEN_KEY) || '';
    },

    logout() {
      localStorage.removeItem(STORAGE_TOKEN_KEY);
    },

    async login() {
      if (!config.clientId) throw new Error('OneID.init({ clientId })가 먼저 필요합니다.');
      const verifier = randomString(48);
      const state = randomString(24);
      const challenge = await sha256Base64Url(verifier);

      sessionStorage.setItem(STORAGE_VERIFIER_KEY, verifier);
      sessionStorage.setItem(STORAGE_STATE_KEY, state);

      const params = new URLSearchParams({
        client_id: config.clientId,
        redirect_uri: config.redirectUri,
        code_challenge: challenge,
        code_challenge_method: 'S256',
        state: state
      });

      global.location.assign(`${config.baseUrl}/oauth-consent.html?${params.toString()}`);
    },

    async handleCallback() {
      const url = new URL(global.location.href);
      const code = url.searchParams.get('code');
      const state = url.searchParams.get('state');
      if (!code || !state) return null;

      const expectedState = sessionStorage.getItem(STORAGE_STATE_KEY);
      const verifier = sessionStorage.getItem(STORAGE_VERIFIER_KEY);
      sessionStorage.removeItem(STORAGE_STATE_KEY);
      sessionStorage.removeItem(STORAGE_VERIFIER_KEY);

      if (!verifier || state !== expectedState) {
        throw new Error('ONEID 로그인 검증(state/PKCE)에 실패했습니다.');
      }

      const res = await fetch(`${config.baseUrl}/api/oauth/token`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          client_id: config.clientId,
          redirect_uri: config.redirectUri,
          code: code,
          code_verifier: verifier
        })
      });

      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.detail || 'ONEID 토큰 교환 실패');
      }

      if (data.access_token) {
        localStorage.setItem(STORAGE_TOKEN_KEY, data.access_token);
      }

      url.searchParams.delete('code');
      url.searchParams.delete('state');
      global.history.replaceState({}, document.title, url.pathname + url.search + url.hash);

      return data;
    },

    async getUser() {
      const token = OneID.getToken();
      if (!token) return null;

      const res = await fetch(`${config.baseUrl}/api/v1/userinfo`, {
        headers: { Authorization: `Bearer ${token}` }
      });

      if (!res.ok) {
        if (res.status === 401) OneID.logout();
        return null;
      }

      const data = await res.json();
      return data.user || null;
    }
  };

  global.OneID = OneID;
})(window);
