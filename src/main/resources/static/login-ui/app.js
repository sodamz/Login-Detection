"use strict";

const byId = (id) => document.getElementById(id);
const content = byId("content");
const notice = byId("notice");
const screens = [...document.querySelectorAll(".screen")];
const tabs = [...document.querySelectorAll("[data-go]")];
const sendCode = byId("send-code");
const codeInput = byId("mfa-code");
const verifyCode = byId("verify-code");
const historyList = byId("history-list");
const historyMessage = byId("history-message");
const historyRefresh = byId("history-refresh");
const dateFormat = new Intl.DateTimeFormat("ko-KR", {
  dateStyle: "medium",
  timeStyle: "short",
  timeZone: "Asia/Seoul",
});
const attemptOutcomes = {
  AUTHENTICATED: ["로그인 성공", "success"],
  MFA_REQUIRED: ["추가 인증 미완료", "info"],
  ACCESS_RESTRICTED: ["접근 제한", "danger"],
  FAILED: ["로그인 실패", "danger"],
  UNKNOWN: ["결과 확인 불가", "info"],
};
const verificationLabels = {
  VERIFIED: "완료",
  REQUIRED: "미완료",
  NOT_REQUIRED: "필요하지 않았음",
  NOT_APPLICABLE: "해당 없음",
  UNKNOWN: "확인할 수 없음",
};
let busy = false;
let currentScreen;
let pendingEmail = "";
let memberRequest;

function showNotice(message, tone = "info") {
  notice.textContent = message;
  notice.dataset.tone = tone;
  notice.hidden = !message;
}

function showScreen(id, { email = "", focus = true } = {}) {
  if (currentScreen === "mfa" && id !== "mfa") {
    codeInput.value = "";
    sendCode.textContent = "인증번호 받기";
    pendingEmail = "";
  }
  if (currentScreen === "done" && id !== "done") clearMemberStatus();
  currentScreen = id;
  content.dataset.screen = id;
  byId("loading").hidden = true;
  byId("tabs").hidden = id !== "login" && id !== "signup";
  for (const screen of screens) screen.hidden = screen.id !== id;
  for (const tab of tabs) {
    if (tab.dataset.go === id) tab.setAttribute("aria-current", "page");
    else tab.removeAttribute("aria-current");
  }
  if (id === "mfa") {
    pendingEmail = email;
    codeInput.disabled = false;
    verifyCode.disabled = false;
  }
  if (id === "done") {
    byId("account-email").textContent = email;
    byId("account-identity").hidden = !email;
    byId("account").hidden = false;
    refreshMemberStatus();
  }
  showNotice("");
  if (focus) byId(id + "-title").focus();
}

function clearMemberStatus() {
  memberRequest?.abort();
  memberRequest = undefined;
  historyRefresh.removeAttribute("aria-disabled");
  historyList.replaceChildren();
  historyMessage.textContent = "";
  byId("account-email").textContent = "";
  byId("member-session-mfa").hidden = true;
  byId("member-mfa-status").textContent = "";
}

function renderHistory(attempts, currentAttempt) {
  const rows = attempts.map((attempt) => {
    const row = document.createElement("li");
    row.className = "history-entry";

    const time = document.createElement("time");
    const date = new Date(attempt.attemptedAt);
    if (!attempt.attemptedAt || Number.isNaN(date.getTime())) {
      time.textContent = "시간 확인 불가";
    } else {
      time.dateTime = attempt.attemptedAt;
      time.textContent = dateFormat.format(date);
    }

    const outcome = document.createElement("span");
    outcome.className = "history-outcome";
    const [label, tone] = attemptOutcomes[attempt.outcome] ?? attemptOutcomes.UNKNOWN;
    outcome.textContent = label;
    outcome.dataset.tone = tone;

    const details = document.createElement("p");
    const labels = [attempt.browser || "브라우저 정보 없음"];
    if (attempt.emailVerification === "VERIFIED") labels.push("이메일 인증 완료");
    if (attempt.attemptId === currentAttempt?.attemptId) labels.push("현재 세션");
    details.textContent = labels.join(" · ");
    row.append(time, outcome, details);
    return row;
  });

  historyList.replaceChildren(...rows);
  historyMessage.textContent = rows.length ? "" : "아직 기록된 로그인 시도가 없어요.";
}

async function refreshMemberStatus() {
  memberRequest?.abort();
  const request = new AbortController();
  memberRequest = request;
  historyRefresh.setAttribute("aria-disabled", "true");
  historyMessage.textContent = "로그인 기록을 불러오는 중이에요.";

  try {
    const result = await api("/login-history", { signal: request.signal });
    if (request.signal.aborted) return;
    if (result?.status !== "AUTHENTICATED" || !Array.isArray(result.attempts)) {
      throw new Error("Unexpected history response");
    }
    byId("member-mfa-status").textContent =
      verificationLabels[result.currentAttempt?.emailVerification] ?? verificationLabels.UNKNOWN;
    byId("member-session-mfa").hidden = false;
    renderHistory(result.attempts, result.currentAttempt);
  } catch (error) {
    if (request.signal.aborted) return;
    if (error instanceof ApiError && error.status === 401) {
      showScreen("login");
      showNotice("로그인 세션이 만료됐어요. 다시 로그인해 주세요.", "error");
    } else {
      historyMessage.textContent = "로그인 기록을 불러오지 못했어요. 새로고침을 눌러 다시 시도해 주세요.";
    }
  } finally {
    if (memberRequest === request) {
      memberRequest = undefined;
      historyRefresh.removeAttribute("aria-disabled");
    }
  }
}

class ApiError extends Error {
  constructor(status, payload) {
    super(payload?.message || "");
    this.status = status;
  }
}

async function api(path, options = {}) {
  const response = await fetch("/api/auth" + path, {
    cache: "no-store",
    credentials: "same-origin",
    ...options,
  });
  const payload = await response.json().catch(() => null);
  if (!response.ok) throw new ApiError(response.status, payload);
  return payload;
}

async function post(path, data, isForm = false) {
  const csrf = await api("/csrf");
  if (!csrf?.headerName || !csrf?.token) throw new Error("보안 토큰을 받지 못했어요.");
  const headers = { [csrf.headerName]: csrf.token };
  let body;
  if (data !== undefined) {
    if (isForm) body = new URLSearchParams(data);
    else {
      headers["Content-Type"] = "application/json";
      body = JSON.stringify(data);
    }
  }
  return api(path, { method: "POST", headers, body });
}

async function run(action, fallback, messages = {}) {
  if (busy) return;
  busy = true;
  showNotice("");
  content.setAttribute("aria-busy", "true");
  const buttons = [...content.querySelectorAll("button:not(:disabled)")];
  for (const button of buttons) button.disabled = true;

  try {
    await action();
  } catch (error) {
    const expected = error instanceof ApiError;
    if (expected && error.status === 401 && (currentScreen === "mfa" || currentScreen === "done")) {
      showScreen("login");
      showNotice("로그인 세션이 만료됐어요. 다시 로그인해 주세요.", "error");
    } else {
      const message = expected ? messages[error.status] || error.message || fallback : fallback;
      showNotice(message, "error");
    }
  } finally {
    for (const button of buttons) button.disabled = false;
    content.setAttribute("aria-busy", "false");
    busy = false;
  }
}

for (const button of tabs) {
  button.addEventListener("click", () => {
    if (button.dataset.go !== currentScreen) showScreen(button.dataset.go);
  });
}

historyRefresh.addEventListener("click", () => {
  if (!busy && !memberRequest) refreshMemberStatus();
});

for (const button of document.querySelectorAll("[data-password]")) {
  button.addEventListener("click", () => {
    const input = byId(button.dataset.password);
    const visible = input.type === "password";
    input.type = visible ? "text" : "password";
    button.textContent = visible ? "숨기기" : "보기";
    button.setAttribute("aria-pressed", String(visible));
  });
}

byId("signup-form").addEventListener("submit", (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  const fields = Object.fromEntries(new FormData(form));
  fields.email = fields.email.trim();
  fields.username = fields.username.trim();
  if (!fields.username || new TextEncoder().encode(fields.password).length > 72) {
    showNotice("이름을 입력하고, 비밀번호는 UTF-8 기준 72바이트 이내로 입력해 주세요.", "error");
    return;
  }

  run(async () => {
    await post("/signup", fields);
    form.reset();
    byId("login-email").value = fields.email;
    showScreen("login");
    showNotice("회원가입이 완료됐어요. 이제 로그인해 주세요.");
  }, "회원가입에 실패했어요. 잠시 후 다시 시도해 주세요.", {
    409: "이미 가입된 이메일이거나 가입 정보가 중복됐어요.",
  });
});

byId("login-form").addEventListener("submit", (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  const fields = Object.fromEntries(new FormData(form));
  fields.email = fields.email.trim();

  run(async () => {
    const result = await post("/login", fields, true);
    byId("login-password").value = "";
    if (result?.status === "MFA_REQUIRED") showScreen("mfa", { email: fields.email });
    else if (result?.status === "AUTHENTICATED") showScreen("done", { email: fields.email });
    else throw new Error("Unexpected login response");
  }, "로그인 요청을 처리하지 못했어요. 잠시 후 다시 시도해 주세요.", {
    401: "이메일 또는 비밀번호가 올바르지 않아요.",
  });
});

sendCode.addEventListener("click", () => {
  run(async () => {
    await post("/email/send");
    codeInput.value = "";
    sendCode.textContent = "인증번호 다시 받기";
    codeInput.focus();
    showNotice("가입한 이메일로 인증번호를 보냈어요.");
  }, "인증번호 발송에 실패했어요. 잠시 후 다시 시도해 주세요.");
});

byId("mfa-form").addEventListener("submit", (event) => {
  event.preventDefault();
  const code = codeInput.value.trim();
  run(async () => {
    const result = await post("/email/verify", { code });
    if (result?.status !== "AUTHENTICATED") throw new Error("Unexpected verification response");
    showScreen("done", { email: pendingEmail });
  }, "이메일 인증을 완료하지 못했어요. 인증번호를 확인해 주세요.");
});

for (const button of document.querySelectorAll("[data-logout]")) {
  button.addEventListener("click", () => {
    run(async () => {
      await post("/logout");
      byId("login-form").reset();
      showScreen("login");
      showNotice("로그아웃했어요.");
    }, "로그아웃에 실패했어요. 잠시 후 다시 시도해 주세요.");
  });
}

async function restoreSession() {
  try {
    const result = await api("/status");
    if (result?.status === "AUTHENTICATED") showScreen("done", { email: result.email, focus: false });
    else if (result?.status === "MFA_REQUIRED") showScreen("mfa", { email: result.email, focus: false });
    else showScreen("login", { focus: false });
  } catch (error) {
    showScreen("login", { focus: false });
    if (!(error instanceof ApiError && error.status === 401)) {
      showNotice("서버 연결 상태를 확인해 주세요.", "error");
    }
  } finally {
    content.setAttribute("aria-busy", "false");
  }
}

restoreSession();
