import { api, initOneID, showMessage } from "./common.js";

const message = document.querySelector("#message");
const consoleBody = document.querySelector("#consoleBody");
const statsEl = document.querySelector("#stats");
const userList = document.querySelector("#userList");
const searchInput = document.querySelector("#searchInput");
const refreshBtn = document.querySelector("#refreshBtn");

const accountSection = document.querySelector("#accountSection");
const accountMessage = document.querySelector("#accountMessage");
const accountTarget = document.querySelector("#accountTarget");
const accountReason = document.querySelector("#accountReason");
const suspendBtn = document.querySelector("#suspendBtn");
const unsuspendBtn = document.querySelector("#unsuspendBtn");
const suspendedAccountList = document.querySelector("#suspendedAccountList");

const ipBlockSection = document.querySelector("#ipBlockSection");
const ipBlockMessage = document.querySelector("#ipBlockMessage");
const blockTarget = document.querySelector("#blockTarget");
const blockReason = document.querySelector("#blockReason");
const blockBtn = document.querySelector("#blockBtn");
const unblockBtn = document.querySelector("#unblockBtn");
const blockedIpList = document.querySelector("#blockedIpList");

const multiAccountSection = document.querySelector("#multiAccountSection");
const detectIpBtn = document.querySelector("#detectIpBtn");
const detectNameBtn = document.querySelector("#detectNameBtn");
const multiAccountMessage = document.querySelector("#multiAccountMessage");
const multiAccountList = document.querySelector("#multiAccountList");

const filterButtons = document.querySelectorAll(".filter-tabs .chip");

const noticeSection = document.querySelector("#noticeSection");
const noticeMessage = document.querySelector("#noticeMessage");
const noticeTitle = document.querySelector("#noticeTitle");
const noticeBody = document.querySelector("#noticeBody");
const noticePostBtn = document.querySelector("#noticePostBtn");
const noticeList = document.querySelector("#noticeList");
let notices = [];

let token = localStorage.getItem("oneid_local_access_token");
let currentAdmin = null;
let allUsers = [];
let currentFilter = "all";

function formatDate(iso) {
  if (!iso) return "-";
  const d = new Date(iso);
  return `${d.getFullYear()}.${String(d.getMonth() + 1).padStart(2, "0")}.${String(d.getDate()).padStart(2, "0")}`;
}

function escapeHtml(str) {
  return String(str ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

function updateStats() {
  document.querySelector("#statTotal").textContent = allUsers.length;
  document.querySelector("#statAdmins").textContent = allUsers.filter((u) => u.is_admin).length;
  document.querySelector("#statSuspended").textContent = allUsers.filter((u) => u.global_suspended).length;
  statsEl.hidden = false;
}

function renderUsers() {
  const q = searchInput.value.trim().toLowerCase();
  const filtered = allUsers.filter((u) => {
    if (currentFilter === "admin" && !u.is_admin) return false;
    if (currentFilter === "suspended" && !u.global_suspended) return false;
    if (!q) return true;
    return u.username.toLowerCase().includes(q) || u.nickname.toLowerCase().includes(q);
  });

  userList.replaceChildren();
  if (!filtered.length) {
    const empty = document.createElement("div");
    empty.className = "admin-empty";
    empty.textContent = "조회된 사용자가 없습니다.";
    userList.appendChild(empty);
    return;
  }

  for (const user of filtered) {
    const isSelf = currentAdmin && user.id === currentAdmin.id;
    const card = document.createElement("article");
    card.className = `user-card${user.global_suspended ? " is-suspended" : ""}`;

    card.innerHTML = `
      <div class="user-main">
        <div class="user-id-block">
          <div class="user-title-row">
            <strong>${escapeHtml(user.nickname)}</strong>
            <span class="user-handle">@${escapeHtml(user.username)}</span>
            <span class="badge ${user.is_admin ? "badge-admin" : "badge-user"}">${user.is_admin ? "관리자" : "일반 사용자"}</span>
            ${isSelf ? '<span class="badge badge-self">본인</span>' : ""}
            ${user.global_suspended ? '<span class="badge badge-danger">정지</span>' : ""}
          </div>
          <p class="user-meta">${user.global_suspended ? "정지" : "활성"} ${formatDate(user.created_at)} ID ${user.id.slice(0, 8)}${user.suspension_reason ? " 사유: " + escapeHtml(user.suspension_reason) : ""}</p>
        </div>

        <div class="user-actions">
          <button type="button" class="button secondary small-btn" data-action="role" ${isSelf ? "disabled" : ""}>
            ${user.is_admin ? "관리자" : "일반 사용자"}
          </button>
          <button type="button" class="button ${user.global_suspended ? "secondary" : "warn-btn"} small-btn" data-action="suspend" ${isSelf ? "disabled" : ""}>
            ${user.global_suspended ? "정지 해제" : "계정 정지"}
          </button>
          <button type="button" class="button danger-btn small-btn" data-action="delete" ${isSelf ? "disabled" : ""}>
            삭제
          </button>
        </div>
      </div>
    `;

    card.querySelector('[data-action="role"]').addEventListener("click", () => toggleRole(user));
    card.querySelector('[data-action="suspend"]').addEventListener("click", () => toggleGlobalSuspension(user));

    const deleteBtn = card.querySelector('[data-action="delete"]');
    deleteBtn.addEventListener("click", () => {
      if (deleteBtn.dataset.armed === "1") {
        removeUser(user);
        return;
      }
      deleteBtn.dataset.armed = "1";
      deleteBtn.textContent = "정말 삭제?";
      deleteBtn.classList.add("danger-btn");
      setTimeout(() => {
        deleteBtn.dataset.armed = "";
        deleteBtn.textContent = "삭제";
      }, 8000);
    });

    userList.appendChild(card);
  }
}

async function loadAll() {
  try {
    allUsers = await api("/api/admin/users", { token });
    updateStats();
    renderUsers();
    showMessage(message, `${allUsers.length}명의 사용자를 찾았습니다.`);
  } catch (error) {
    showMessage(message, error.message || "문제가 발생했습니다. 다시 시도해주세요.", true);
  }
}

async function toggleRole(user) {
  const nextRole = user.is_admin ? "user" : "admin";
  try {
    await api(`/api/admin/users/${encodeURIComponent(user.id)}/role`, {
      method: "PATCH",
      token,
      body: { role: nextRole },
    });
    await loadAll();
    await loadSuspendedAccounts();
    showMessage(message, `@${user.username} 권한을 ${nextRole === "admin" ? "관리자" : "일반 사용자"}로 변경했습니다.`);
  } catch (error) {
    showMessage(message, error.message, true);
  }
}

async function toggleGlobalSuspension(user) {
  const nextSuspended = !user.global_suspended;
  const reason = nextSuspended ? "관리자 콘솔에서 정지" : null;
  try {
    await api(`/api/admin/users/${encodeURIComponent(user.id)}/suspension`, {
      method: "PATCH",
      token,
      body: { suspended: nextSuspended, reason },
    });
    await loadAll();
    await loadSuspendedAccounts();
    showMessage(
      message,
      nextSuspended
        ? `@${user.username} (${user.nickname}) 계정을 정지했습니다. 사유를 바꾸려면 ‘계정 정지’ 칸에서 다시 정지하세요.`
        : `@${user.username} (${user.nickname}) 계정 정지를 해제했습니다.`,
    );
  } catch (error) {
    showMessage(message, error.message, true);
  }
}

// --- 계정 정지 (IP 차단과 별개) ---
async function loadSuspendedAccounts() {
  try {
    const users = await api("/api/admin/users", { token });
    const suspended = users.filter((u) => u.global_suspended);

    suspendedAccountList.replaceChildren();
    if (!suspended.length) {
      const empty = document.createElement("div");
      empty.className = "admin-empty";
      empty.textContent = "정지된 계정이 없습니다.";
      suspendedAccountList.appendChild(empty);
      return;
    }

    for (const u of suspended) {
      const card = document.createElement("article");
      card.className = "user-card is-suspended";
      card.innerHTML = `
        <div class="user-main">
          <div class="user-id-block">
            <div class="user-title-row">
              <strong>${escapeHtml(u.nickname)}</strong>
              <span class="user-handle">@${escapeHtml(u.username)}</span>
              <span class="badge badge-danger">정지</span>
            </div>
            <p class="user-meta">${u.suspension_reason ? "사유: " + escapeHtml(u.suspension_reason) : "사유 없음"}</p>
          </div>
          <div class="user-actions">
            <button type="button" class="button secondary small-btn" data-action="unsuspend">정지 해제</button>
          </div>
        </div>
      `;
      card.querySelector('[data-action="unsuspend"]').addEventListener("click", async () => {
        try {
          await api(`/api/admin/users/${encodeURIComponent(u.id)}/suspension`, {
            method: "PATCH",
            token,
            body: { suspended: false, reason: null },
          });
          showMessage(accountMessage, `@${u.username} 계정 정지를 해제했습니다. (IP 차단은 그대로입니다)`);
          await loadSuspendedAccounts();
          await loadAll();
        } catch (error) {
          showMessage(accountMessage, error.message, true);
        }
      });
      suspendedAccountList.appendChild(card);
    }
  } catch (error) {
    showMessage(accountMessage, error.message, true);
  }
}

async function setAccountSuspension(suspend) {
  const target = accountTarget.value.trim();
  if (!target) {
    showMessage(accountMessage, "닉네임 또는 사용자명을 입력해주세요.", true);
    return;
  }
  const reason = accountReason.value.trim() || null;

  try {
    await api("/api/admin/block", {
      method: "POST",
      token,
      body: { target, reason, block: suspend },
    });
    accountTarget.value = "";
    accountReason.value = "";
    showMessage(
      accountMessage,
      suspend
        ? `${target} 계정을 정지했습니다. (IP는 차단되지 않습니다)`
        : `${target} 계정 정지를 해제했습니다. (IP 차단은 그대로입니다)`,
    );
    await loadSuspendedAccounts();
    await loadAll();
  } catch (error) {
    showMessage(accountMessage, error.message, true);
  }
}

// --- IP 차단 (계정 정지와 별개) ---
async function loadBlockedIps() {
  try {
    const blocks = await api("/api/admin/ip-blocks", { token });

    blockedIpList.replaceChildren();
    if (!blocks.length) {
      const empty = document.createElement("div");
      empty.className = "admin-empty";
      empty.textContent = "차단된 IP가 없습니다.";
      blockedIpList.appendChild(empty);
      return;
    }

    for (const b of blocks) {
      const card = document.createElement("article");
      card.className = "user-card is-suspended";
      card.innerHTML = `
        <div class="user-main">
          <div class="user-id-block">
            <div class="user-title-row">
              <strong>${escapeHtml(b.ip_prefix)}</strong>
              <span class="badge badge-danger">IP 차단</span>
            </div>
            <p class="user-meta">${b.reason ? "사유: " + escapeHtml(b.reason) + " " : ""}${formatDate(b.created_at)}</p>
          </div>
          <div class="user-actions">
            <button type="button" class="button secondary small-btn" data-action="unblock">차단 해제</button>
          </div>
        </div>
      `;
      card.querySelector('[data-action="unblock"]').addEventListener("click", async () => {
        try {
          await api(`/api/admin/ip-blocks/${b.ip_prefix}`, { method: "DELETE", token });
          showMessage(ipBlockMessage, `${b.ip_prefix} 차단을 해제했습니다.`);
          await loadBlockedIps();
        } catch (error) {
          showMessage(ipBlockMessage, error.message, true);
        }
      });
      blockedIpList.appendChild(card);
    }
  } catch (error) {
    showMessage(ipBlockMessage, error.message, true);
  }
}

async function setIpBlock(block) {
  const target = blockTarget.value.trim().replace(/^@/, "");
  if (!target) {
    showMessage(ipBlockMessage, "닉네임을 입력해주세요.", true);
    return;
  }
  const reason = blockReason.value.trim() || null;

  try {
    const result = await api("/api/admin/ip-blocks/by-nickname", {
      method: "POST",
      token,
      body: { nickname: target, reason, block },
    });
    blockTarget.value = "";
    blockReason.value = "";
    showMessage(
      ipBlockMessage,
      block
        ? `${result.nickname} 계정이 마지막으로 접속한 IP 대역 ${result.ip_prefix}을(를) 차단했습니다.`
        : `${result.nickname} 계정의 IP 대역 ${result.ip_prefix} 차단을 해제했습니다.`,
    );
    await loadBlockedIps();
  } catch (error) {
    showMessage(ipBlockMessage, error.message, true);
  }
}

// --- 다중 계정 검사 ---
function renderMultiEmpty(text) {
  multiAccountList.replaceChildren();
  const empty = document.createElement("div");
  empty.className = "admin-empty";
  empty.textContent = text;
  multiAccountList.appendChild(empty);
}

async function detectMultiAccountsByIp() {
  showMessage(multiAccountMessage, "IP 기반 검사 중…");
  try {
    const groups = await api("/api/admin/multi-accounts", { token });
    multiAccountList.replaceChildren();
    if (!groups.length) {
      renderMultiEmpty("같은 IP를 사용하는 계정이 없습니다.");
      showMessage(multiAccountMessage, "같은 IP를 사용하는 계정이 없습니다.");
      return;
    }

    for (const group of groups) {
      const card = document.createElement("article");
      card.className = "user-card";
      const names = group.users
        .map((u) => `<li>@${escapeHtml(u.username)} (${escapeHtml(u.nickname)})${u.global_suspended ? ' <span class="badge badge-danger">정지</span>' : ""}</li>`)
        .join("");
      card.innerHTML = `
        <div class="user-main">
          <div class="user-id-block">
            <div class="user-title-row">
              <strong>${escapeHtml(group.ip)}</strong>
              <span class="badge badge-danger">${group.account_count}개 계정</span>
            </div>
            <ul class="user-meta">${names}</ul>
          </div>
        </div>
      `;
      multiAccountList.appendChild(card);
    }
    showMessage(multiAccountMessage, `${groups.length}개의 IP에서 중복 계정을 찾았습니다.`);
  } catch (error) {
    showMessage(multiAccountMessage, error.message, true);
  }
}

async function detectSimilarNames() {
  showMessage(multiAccountMessage, "이름 유사도 검사 중…");
  try {
    const pairs = await api("/api/admin/similar-names", { token });
    multiAccountList.replaceChildren();
    if (!pairs.length) {
      renderMultiEmpty("유사한 이름의 계정이 없습니다.");
      showMessage(multiAccountMessage, "유사한 이름의 계정이 없습니다.");
      return;
    }

    for (const pair of pairs) {
      const card = document.createElement("article");
      card.className = "user-card";
      card.innerHTML = `
        <div class="user-main">
          <div class="user-id-block">
            <div class="user-title-row">
              <strong>@${escapeHtml(pair.user_a.username)}</strong>
              <span class="user-handle">↔ @${escapeHtml(pair.user_b.username)}</span>
              <span class="badge badge-admin">유사도 ${pair.similarity}</span>
            </div>
            <p class="user-meta">${escapeHtml(pair.user_a.nickname)} · ${escapeHtml(pair.user_b.nickname)}</p>
          </div>
        </div>
      `;
      multiAccountList.appendChild(card);
    }
    showMessage(multiAccountMessage, `${pairs.length}쌍의 유사 계정을 찾았습니다.`);
  } catch (error) {
    showMessage(multiAccountMessage, error.message, true);
  }
}

async function removeUser(user) {
  try {
    await api(`/api/admin/users/${encodeURIComponent(user.id)}`, {
      method: "DELETE",
      token,
    });
    await loadAll();
    await loadSuspendedAccounts();
    showMessage(message, `@${user.username} (${user.nickname}) 계정을 삭제했습니다.`);
  } catch (error) {
    showMessage(message, error.message, true);
  }
}

async function loadNotices() {
  try {
    notices = await api("/api/notices", { token });
    noticeList.replaceChildren();
    if (!notices.length) {
      const empty = document.createElement("div");
      empty.className = "admin-empty";
      empty.textContent = "등록된 공지가 없습니다.";
      noticeList.appendChild(empty);
      return;
    }
    for (const n of notices) {
      const card = document.createElement("article");
      card.className = "user-card is-suspended";
      card.innerHTML = `
        <div class="user-main">
          <div class="user-id-block">
            <div class="user-title-row">
              <strong>${escapeHtml(n.title)}</strong>
            </div>
            <p class="user-meta">${escapeHtml(n.body)}</p>
          </div>
        </div>
      `;
      noticeList.appendChild(card);
    }
  } catch (error) {
    showMessage(noticeMessage, error.message, true);
  }
}

async function postNotice() {
  const title = noticeTitle.value.trim();
  const body = noticeBody.value.trim();
  if (!title || !body) {
    showMessage(noticeMessage, "공지 제목과 내용을 입력해주세요.", true);
    return;
  }
  try {
    await api("/api/admin/notices", {
      method: "POST",
      token,
      body: { title, body },
    });
    showMessage(noticeMessage, "공지가 등록되었습니다.");
    noticeTitle.value = "";
    noticeBody.value = "";
    await loadNotices();
  } catch (error) {
    showMessage(noticeMessage, error.message, true);
  }
}

noticePostBtn.addEventListener("click", postNotice);

try {
  await initOneID();
  if (!token) throw new Error("로그인 토큰이 필요합니다.");
  currentAdmin = await api("/api/auth/me", { token });
  if (!currentAdmin.is_admin) {
    throw new Error("관리자만 접근할 수 있습니다.");
  }
  consoleBody.hidden = false;
  accountSection.hidden = false;
  ipBlockSection.hidden = false;
  multiAccountSection.hidden = false;
  noticeSection.hidden = false;
  loadNotices();
  loadSuspendedAccounts();
  loadBlockedIps();
  await loadAll();
} catch (error) {
  showMessage(message, error.message || "문제가 발생했습니다. 다시 시도해주세요.", true);
  if (error.message === "로그인 토큰이 필요합니다.") {
    setTimeout(() => location.assign("/login.html?next=%2Fadmin.html"), 700);
  }
}

searchInput.addEventListener("input", renderUsers);
refreshBtn.addEventListener("click", async () => {
  await loadAll();
  await loadSuspendedAccounts();
  await loadBlockedIps();
});
filterButtons.forEach((btn) => {
  btn.addEventListener("click", () => {
    filterButtons.forEach((b) => b.classList.remove("active"));
    btn.classList.add("active");
    currentFilter = btn.dataset.filter;
    renderUsers();
  });
});

suspendBtn.addEventListener("click", () => setAccountSuspension(true));
unsuspendBtn.addEventListener("click", () => setAccountSuspension(false));
blockBtn.addEventListener("click", () => setIpBlock(true));
unblockBtn.addEventListener("click", () => setIpBlock(false));

detectIpBtn.addEventListener("click", detectMultiAccountsByIp);
detectNameBtn.addEventListener("click", detectSimilarNames);

document.querySelector("#logout").addEventListener("click", () => {
  localStorage.removeItem("oneid_local_access_token");
  location.assign("/");
});
