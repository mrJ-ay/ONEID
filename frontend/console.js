import { api, initOneID, showMessage } from "./common.js";

const devMessage = document.querySelector("#devMessage");
const devConsoleBody = document.querySelector("#devConsoleBody");
const newClientId = document.querySelector("#newClientId");
const newAppName = document.querySelector("#newAppName");
const newRedirectUris = document.querySelector("#newRedirectUris");
const createClientBtn = document.querySelector("#createClientBtn");
const issuedKeyBox = document.querySelector("#issuedKeyBox");
const clientList = document.querySelector("#clientList");
const refreshClientsBtn = document.querySelector("#refreshClientsBtn");

const token = localStorage.getItem("oneid_local_access_token");
const oneidOrigin = window.location.origin;

function escapeHtml(str) {
  return String(str ?? "").replace(/[&<>"']/g, (c) => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;",
  }[c]));
}

function parseUris(raw) {
  return raw
    .split(/[\n,]+/)
    .map((s) => s.trim())
    .filter(Boolean);
}

function buildFrontendSnippet(clientId) {
  return `<script src="${oneidOrigin}/oneid-sdk.js"></script>
<script>
  OneID.init({ clientId: "${clientId}" });
  (async () => {
    await OneID.handleCallback();
    const user = await OneID.getUser();
    console.log("로그인 유저:", user);
  })();
</script>
<button onclick="OneID.login()">ONEID로 로그인</button>`;
}

function buildRestSnippet(apiKey = "발급받은_API_KEY") {
  return `// 웹이 아니어도(게임·앱·봇·서버) HTTP 요청만으로 바로 로그인 & 검증 가능
// 1) 직접 로그인
const loginRes = await fetch("${oneidOrigin}/api/auth/login", {
  method: "POST",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify({ username: "아이디", password: "비밀번호" })
});
const { access_token, user } = await loginRes.json();

// 2) 서버/앱에서 토큰 검증
const verifyRes = await fetch("${oneidOrigin}/api/v1/token/verify", {
  method: "POST",
  headers: {
    "Content-Type": "application/json",
    "X-API-Key": "${apiKey}"
  },
  body: JSON.stringify({ token: access_token })
});
const verified = await verifyRes.json(); // { valid: true, user: { id, username, nickname, role } }`;
}

function buildReadmeMarkdown(client, apiKey) {
  const keyText = apiKey || "<기존_발급받은_API_KEY>";
  const uris = (client.redirect_uris || []).map((u) => `- \`${u}\``).join("\n") || "- (없음)";
  const feSnippet = buildFrontendSnippet(client.client_id);
  const restSnippet = buildRestSnippet(keyText);

  return `# ONEID 연동 가이드 (${client.app_name || client.client_id})

> 환경변수 설정이나 ONEID 서버 재배포 없이 바로 연결해 쓰는 통합 로그인 가이드입니다.

## 1. 앱 정보
- **ONEID 서버**: \`${oneidOrigin}\`
- **서비스 이름**: ${client.app_name || client.client_id}
- **Client ID**: \`${client.client_id}\`
- **API Key**: \`${keyText}\`
- **등록된 Redirect URIs**:
${uris}

---

## 2. 브라우저(웹) 연동 — 3줄 SDK
HTML/JS 프로젝트에 아래 코드를 넣으면 PKCE 로그인, 콜백 처리, 유저 정보 조회가 바로 동작합니다.

\`\`\`html
${feSnippet}
\`\`\`

---

## 3. 범용 REST API 연동 (게임 · 모바일 · 데스크톱 · 봇 · 백엔드)
웹이 아닌 환경에서도 HTTP 요청만으로 로그인과 토큰 검증을 할 수 있습니다.

\`\`\`javascript
${restSnippet}
\`\`\`

---

## 4. 주요 API 엔드포인트 요약
| 용도 | 메서드 & 경로 | 헤더 / 바디 |
| --- | --- | --- |
| 직접 로그인 | \`POST ${oneidOrigin}/api/auth/login\` | \`{ "username": "...", "password": "..." }\` |
| 유저 정보 조회 | \`GET ${oneidOrigin}/api/v1/userinfo\` | \`Authorization: Bearer <token>\` |
| 토큰 검증 (서버용) | \`POST ${oneidOrigin}/api/v1/token/verify\` | \`X-API-Key: ${keyText}\`, \`{ "token": "..." }\` |
| OAuth2 토큰 교환 | \`POST ${oneidOrigin}/api/oauth/token\` | \`{ "client_id", "redirect_uri", "code", "code_verifier" }\` |

---

## 5. 주의사항
- **API Key**는 서버/앱 비밀값으로 관리하고, 브라우저 공개 코드에는 노출하지 마세요.
- 브라우저 OAuth2 로그인 시 \`redirect_uri\`는 위 목록에 등록된 주소와 일치해야 합니다 (ONEID 개발자 페이지에서 언제든 수정 가능).
`;
}

function downloadReadme(client, apiKey) {
  const md = buildReadmeMarkdown(client, apiKey);
  const blob = new Blob([md], { type: "text/markdown;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = `ONEID_${client.client_id}_README.md`;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function showIssuedKeyBox(titleText, client, apiKey) {
  issuedKeyBox.hidden = false;
  issuedKeyBox.innerHTML = `
    <strong>${escapeHtml(titleText)} (이 창을 닫으면 다시 볼 수 없습니다):</strong><br>
    <code style="display:inline-block;margin:6px 0;">${escapeHtml(apiKey)}</code><br>
    <button type="button" id="downloadIssuedReadmeBtn" class="button small-btn" style="margin-top:6px;">연동 가이드 README.md 다운로드</button>
  `;
  document.querySelector("#downloadIssuedReadmeBtn")?.addEventListener("click", () => {
    downloadReadme(client, apiKey);
  });
}

function renderClients(clients) {
  clientList.replaceChildren();
  if (!clients.length) {
    const empty = document.createElement("p");
    empty.className = "intro";
    empty.textContent = "아직 등록된 앱이 없습니다. 위에서 새 앱을 등록해 보세요.";
    clientList.appendChild(empty);
    return;
  }

  clients.forEach((c) => {
    const item = document.createElement("div");
    item.className = "dev-app-item";

    const urisText = (c.redirect_uris || []).join("\n");
    const feCode = buildFrontendSnippet(c.client_id);
    const restCode = buildRestSnippet();

    item.innerHTML = `
      <div class="dev-app-head">
        <div>
          <strong>${escapeHtml(c.app_name)}</strong>
          <code>${escapeHtml(c.client_id)}</code>
          <span>(${c.is_active ? "활성" : "비활성"})</span>
        </div>
        <div>API Key: <code>${escapeHtml(c.api_key_prefix)}</code></div>
      </div>
      <div class="dev-field">
        <label>Redirect URIs</label>
        <textarea class="edit-uris" rows="2">${escapeHtml(urisText)}</textarea>
      </div>
      <div class="dev-actions">
        <button type="button" class="button small-btn save-uris-btn">URI 저장</button>
        <button type="button" class="button secondary small-btn download-readme-btn">가이드 README.md</button>
        <button type="button" class="button secondary small-btn toggle-active-btn">${c.is_active ? "비활성화" : "활성화"}</button>
        <button type="button" class="button secondary small-btn rotate-key-btn">API Key 재발급</button>
        <button type="button" class="button danger-btn small-btn delete-client-btn">삭제</button>
      </div>
      <details style="margin-top:10px;">
        <summary style="cursor:pointer;font-weight:700;">연동 코드 보기 (브라우저 SDK / REST API)</summary>
        <p style="margin:8px 0 4px;font-size:13px;font-weight:700;">브라우저 OAuth2 SDK (웹)</p>
        <pre class="dev-code">${escapeHtml(feCode)}</pre>
        <p style="margin:8px 0 4px;font-size:13px;font-weight:700;">범용 REST API (게임·모바일·데스크톱·봇·백엔드)</p>
        <pre class="dev-code">${escapeHtml(restCode)}</pre>
      </details>
    `;

    item.querySelector(".download-readme-btn").addEventListener("click", () => {
      downloadReadme(c, "");
    });

    item.querySelector(".save-uris-btn").addEventListener("click", async () => {
      const uris = parseUris(item.querySelector(".edit-uris").value);
      try {
        await api(`/api/dev/clients/${encodeURIComponent(c.client_id)}`, {
          method: "PATCH",
          token,
          body: { redirect_uris: uris },
        });
        showMessage(devMessage, `${c.client_id} Redirect URI가 저장되었습니다.`);
        await loadClients();
      } catch (err) {
        showMessage(devMessage, err.message, true);
      }
    });

    item.querySelector(".toggle-active-btn").addEventListener("click", async () => {
      try {
        await api(`/api/dev/clients/${encodeURIComponent(c.client_id)}`, {
          method: "PATCH",
          token,
          body: { is_active: !c.is_active },
        });
        await loadClients();
      } catch (err) {
        showMessage(devMessage, err.message, true);
      }
    });

    item.querySelector(".rotate-key-btn").addEventListener("click", async () => {
      if (!confirm(`${c.client_id}의 기존 API Key가 무효화됩니다. 재발급할까요?`)) return;
      try {
        const res = await api(`/api/dev/clients/${encodeURIComponent(c.client_id)}/rotate-key`, {
          method: "POST",
          token,
        });
        showIssuedKeyBox(`${res.client_id} 새 API Key`, c, res.api_key);
        downloadReadme(c, res.api_key);
        await loadClients();
      } catch (err) {
        showMessage(devMessage, err.message, true);
      }
    });

    item.querySelector(".delete-client-btn").addEventListener("click", async () => {
      if (!confirm(`정말 ${c.client_id} 앱을 삭제할까요?`)) return;
      try {
        await api(`/api/dev/clients/${encodeURIComponent(c.client_id)}`, {
          method: "DELETE",
          token,
        });
        showMessage(devMessage, `${c.client_id} 앱이 삭제되었습니다.`);
        await loadClients();
      } catch (err) {
        showMessage(devMessage, err.message, true);
      }
    });

    clientList.appendChild(item);
  });
}

async function loadClients() {
  const data = await api("/api/dev/clients", { token });
  renderClients(data.clients || []);
}

createClientBtn.addEventListener("click", async () => {
  const clientId = newClientId.value.trim();
  const appName = newAppName.value.trim();
  const redirectUris = parseUris(newRedirectUris.value);

  if (!clientId || !appName || !redirectUris.length) {
    showMessage(devMessage, "Client ID, 서비스 이름, Redirect URI를 모두 입력해주세요.", true);
    return;
  }

  try {
    const res = await api("/api/dev/clients", {
      method: "POST",
      token,
      body: { client_id: clientId, app_name: appName, redirect_uris: redirectUris },
    });
    showIssuedKeyBox(`${res.client_id} 등록 완료! API Key`, res, res.api_key);
    downloadReadme(res, res.api_key);
    newClientId.value = "";
    newAppName.value = "";
    newRedirectUris.value = "";
    showMessage(devMessage, "새 앱이 등록되었고 연동 가이드 README.md가 다운로드되었습니다.");
    await loadClients();
  } catch (err) {
    showMessage(devMessage, err.message, true);
  }
});

refreshClientsBtn.addEventListener("click", loadClients);

document.querySelector("#logout").addEventListener("click", () => {
  localStorage.removeItem("oneid_local_access_token");
  location.assign("/");
});

try {
  await initOneID();
  if (!token) throw new Error("로그인이 필요합니다.");
  const me = await api("/api/auth/me", { token });
  showMessage(devMessage, `${me.nickname}님으로 로그인됨 — 새 앱을 등록하고 바로 사용할 수 있습니다.`);
  devConsoleBody.hidden = false;
  await loadClients();
} catch (err) {
  showMessage(devMessage, err.message || "로그인이 필요합니다.", true);
  setTimeout(() => location.assign("/login.html?next=%2Fconsole.html"), 700);
}
