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
const accountChangeTabs = [...document.querySelectorAll("[data-account-change]")];
const sendPasswordChangeCode = byId("send-password-change-code");
const passwordChangeForm = byId("password-change-form");
const emailChangeForms = [
  byId("email-change-request-form"),
  byId("email-change-current-form"),
  byId("email-change-confirm-form"),
];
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
let memberEmail = "";
let newMemberEmail = "";
// Token from the "this wasn't me" link of a notification email; read once, then removed from the URL.
const reportToken = new URLSearchParams(location.search).get("report");
if (reportToken) history.replaceState(null, "", location.pathname);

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
  if (currentScreen === "account-settings" && id !== "account-settings") resetAccountSettings();
  if (currentScreen === "admin" && id !== "admin") stopAdminDashboard();
  if (id !== "done" && id !== "account-settings" && id !== "admin") memberEmail = "";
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
    memberEmail = email || memberEmail;
    byId("account-email").textContent = memberEmail;
    byId("account-identity").hidden = !memberEmail;
    byId("account").hidden = false;
    refreshMemberStatus();
    checkAdmin();
  }
  if (id === "admin") startAdminDashboard();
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

function showAccountChange(action) {
  for (const tab of accountChangeTabs) {
    const selected = tab.dataset.accountChange === action;
    tab.setAttribute("aria-pressed", String(selected));
    byId(tab.getAttribute("aria-controls")).hidden = !selected;
  }
}

function showEmailChangeStep(index, { focus = true } = {}) {
  for (const [step, form] of emailChangeForms.entries()) form.hidden = step !== index;
  byId("restart-email-change").hidden = index === 0;
  if (focus) emailChangeForms[index].querySelector("input").focus();
}

function resetPasswordChange() {
  passwordChangeForm.reset();
  passwordChangeForm.hidden = true;
  sendPasswordChangeCode.textContent = "현재 이메일로 인증번호 받기";
}

function resetEmailChange() {
  for (const form of emailChangeForms) form.reset();
  newMemberEmail = "";
  showEmailChangeStep(0, { focus: false });
}

function resetAccountSettings() {
  resetPasswordChange();
  resetEmailChange();
  showAccountChange("password");
}

function finishAccountChange(email, message) {
  byId("login-form").reset();
  byId("login-email").value = email;
  showScreen("login");
  showNotice(message);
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
    if (attempt.network) labels.push(attempt.network);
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

// Coarse browser characteristics. The server compares them with those at the trusted device's last
// email verification and asks for an email code again when they differ.
function deviceHeaders() {
  const headers = {};
  if (window.screen?.width && window.screen?.height) {
    headers["X-Device-Screen"] = `${window.screen.width}x${window.screen.height}`;
  }
  try {
    const zone = Intl.DateTimeFormat().resolvedOptions().timeZone;
    if (zone) headers["X-Device-Timezone"] = zone;
  } catch {
    // Older browsers without time zone support send no time zone.
  }
  if (navigator.language) headers["X-Device-Language"] = navigator.language;
  return headers;
}

// Demo only: when the server runs with login.network.simulation=true, the login screen can pretend to connect
// from another place. The choice lasts for this tab.
const DEMO_LOCATION_KEY = "demoLocation";
let demoLocationHeaderName = "";

function demoLocationHeader() {
  const place = sessionStorage.getItem(DEMO_LOCATION_KEY);
  return demoLocationHeaderName && place ? { [demoLocationHeaderName]: place } : {};
}

async function loadDemoLocations() {
  try {
    const response = await fetch("/api/auth/network/simulation", { cache: "no-store" });
    const result = response.ok ? await response.json() : null;
    if (!result?.enabled || !Array.isArray(result.presets)) return;
    demoLocationHeaderName = result.header;
    const select = byId("demo-location");
    select.append(...result.presets.map(({ id, label }) => new Option(label, id)));
    select.value = sessionStorage.getItem(DEMO_LOCATION_KEY) || "";
    select.addEventListener("change", () => {
      if (select.value) sessionStorage.setItem(DEMO_LOCATION_KEY, select.value);
      else sessionStorage.removeItem(DEMO_LOCATION_KEY);
    });
    byId("demo-location-field").hidden = false;
  } catch {
    // Without the demo picker the login works as usual.
  }
}

async function api(path, options = {}) {
  const response = await fetch("/api/auth" + path, {
    cache: "no-store",
    credentials: "same-origin",
    ...options,
    headers: { ...deviceHeaders(), ...demoLocationHeader(), ...options.headers },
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
    if (expected && error.status === 401 && ["mfa", "done", "account-settings", "admin"].includes(currentScreen)) {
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

byId("open-account-settings").addEventListener("click", () => showScreen("account-settings"));
byId("login-report-confirm").addEventListener("click", () => {
  run(async () => {
    const result = await post("/login-report", { token: reportToken });
    showScreen("login");
    showNotice(result?.message || "모든 기기에서 로그아웃했어요. 다시 로그인한 뒤 비밀번호를 바꿔 주세요.");
  }, "신고를 처리하지 못했어요. 잠시 후 다시 시도해 주세요.", {
    400: "링크가 만료되었거나 이미 사용되었어요. 로그인한 뒤 비밀번호를 바꿔 주세요.",
  });
});

byId("login-report-cancel").addEventListener("click", () => restoreSession());

byId("close-account-settings").addEventListener("click", () => showScreen("done"));

for (const tab of accountChangeTabs) {
  tab.addEventListener("click", () => {
    showAccountChange(tab.dataset.accountChange);
    showNotice("");
  });
}

sendPasswordChangeCode.addEventListener("click", () => {
  run(async () => {
    const result = await post("/account/password/send");
    if (result?.status !== "CODE_SENT") throw new Error("Unexpected code response");
    resetEmailChange();
    sendPasswordChangeCode.textContent = "인증번호 다시 받기";
    passwordChangeForm.hidden = false;
    byId("password-change-code").value = "";
    byId("password-change-code").focus();
    showNotice("현재 이메일로 인증번호를 보냈어요.");
  }, "인증번호를 보내지 못했어요. 잠시 후 다시 시도해 주세요.");
});

passwordChangeForm.addEventListener("submit", (event) => {
  event.preventDefault();
  const { code, newPassword, confirmation } = Object.fromEntries(new FormData(passwordChangeForm));
  if (newPassword !== confirmation) {
    showNotice("새 비밀번호와 비밀번호 확인이 일치하지 않아요.", "error");
    byId("confirm-account-password").focus();
    return;
  }
  if (new TextEncoder().encode(newPassword).length > 72) {
    showNotice("비밀번호는 UTF-8 기준 72바이트 이내로 입력해 주세요.", "error");
    byId("new-account-password").focus();
    return;
  }

  run(async () => {
    const result = await post("/account/password/change", { code, newPassword });
    if (result?.status !== "RELOGIN_REQUIRED") throw new Error("Unexpected change response");
    finishAccountChange(memberEmail, "비밀번호가 바뀌었어요. 새 비밀번호로 로그인해 주세요.");
  }, "비밀번호를 변경하지 못했어요. 인증번호를 확인해 주세요.");
});

emailChangeForms[0].addEventListener("submit", (event) => {
  event.preventDefault();
  const newEmail = byId("new-account-email").value.trim();
  run(async () => {
    const result = await post("/account/email/send", { newEmail });
    if (result?.status !== "CURRENT_EMAIL_CODE_SENT") throw new Error("Unexpected code response");
    resetPasswordChange();
    newMemberEmail = newEmail;
    showEmailChangeStep(1);
    showNotice("현재 이메일로 인증번호를 보냈어요.");
  }, "인증번호를 보내지 못했어요. 새 이메일을 확인해 주세요.");
});

emailChangeForms[1].addEventListener("submit", (event) => {
  event.preventDefault();
  const code = byId("current-email-change-code").value;
  run(async () => {
    const result = await post("/account/email/verify-current", { code });
    if (result?.status !== "NEW_EMAIL_CODE_SENT") throw new Error("Unexpected verification response");
    emailChangeForms[1].reset();
    showEmailChangeStep(2);
    showNotice(`${newMemberEmail}로 인증번호를 보냈어요.`);
  }, "현재 이메일을 인증하지 못했어요. 인증번호를 확인해 주세요.");
});

emailChangeForms[2].addEventListener("submit", (event) => {
  event.preventDefault();
  const code = byId("new-email-change-code").value;
  run(async () => {
    const result = await post("/account/email/change", { code });
    if (result?.status !== "RELOGIN_REQUIRED") throw new Error("Unexpected change response");
    finishAccountChange(newMemberEmail, "이메일이 바뀌었어요. 새 이메일로 로그인해 주세요.");
  }, "이메일을 변경하지 못했어요. 인증번호를 확인해 주세요.");
});

byId("restart-email-change").addEventListener("click", () => {
  emailChangeForms[1].reset();
  emailChangeForms[2].reset();
  newMemberEmail = "";
  showEmailChangeStep(0);
  showNotice("");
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

// Password typing rhythm. Only times leave the browser: how long each key was held and the gap to the next key,
// in order. Key names stay in memory here (to pair presses with releases) and are never sent. Corrections with
// Backspace mark one gap as unmeasured ("x"); pasting, autofill, cursor keys or a count that does not match the
// password send nothing, and the server then has no rhythm for this login.
const typing = { keys: [], open: new Map(), broken: false, gapUnknown: false };
const passwordInput = byId("login-password");

function resetTyping() {
  typing.keys = [];
  typing.open.clear();
  typing.broken = false;
  typing.gapUnknown = false;
}

passwordInput.addEventListener("keydown", (event) => {
  if (event.isComposing || event.repeat) return;
  if (["Shift", "CapsLock", "Enter", "Tab"].includes(event.key)) return;
  if (event.ctrlKey || event.metaKey || event.altKey) {
    typing.broken = true;
    return;
  }
  if (event.key === "Backspace") {
    if (typing.keys.length) typing.keys.pop();
    typing.gapUnknown = true;
    if (!passwordInput.value || passwordInput.selectionStart !== passwordInput.selectionEnd) resetTyping();
    return;
  }
  if (event.key.length !== 1) {
    typing.broken = true;
    return;
  }
  const key = { down: event.timeStamp, up: null, gapUnknown: typing.gapUnknown };
  typing.gapUnknown = false;
  typing.keys.push(key);
  typing.open.set(event.code || event.key, key);
});

passwordInput.addEventListener("keyup", (event) => {
  const key = typing.open.get(event.code || event.key);
  if (!key) return;
  key.up = event.timeStamp;
  typing.open.delete(event.code || event.key);
});

passwordInput.addEventListener("input", (event) => {
  if (!passwordInput.value) resetTyping();
  else if (event.inputType && !["insertText", "deleteContentBackward"].includes(event.inputType)) typing.broken = true;
});
passwordInput.addEventListener("paste", () => { typing.broken = true; });
passwordInput.addEventListener("drop", () => { typing.broken = true; });

function typingSample(password) {
  const keys = typing.keys;
  if (typing.broken || keys.length < 2 || keys.length !== password.length || keys.some((key) => key.up === null)) {
    return null;
  }
  const dwell = keys.map((key) => Math.round(key.up - key.down));
  const flight = keys.slice(1).map((key, i) => (key.gapUnknown ? "x" : Math.round(key.down - keys[i].up)));
  return `${dwell.join(",")};${flight.join(",")}`;
}

byId("login-form").addEventListener("submit", (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  const fields = Object.fromEntries(new FormData(form));
  fields.email = fields.email.trim();
  const sample = typingSample(fields.password);
  if (sample) fields.typing = sample;
  resetTyping();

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

// Admin detection dashboard: shown to accounts listed in login.admin.emails. Refreshes every few seconds so a
// login made in another browser during a demo shows up on its own.
const ADMIN_REFRESH_MS = 5000;
const decisionLabels = {
  ALLOW: ["바로 허용", "✓"],
  REQUIRE_ADDITIONAL_AUTH: ["추가 인증", "!"],
  RESTRICT_ACCESS: ["차단", "✕"],
  FAILED_PASSWORD: ["비밀번호 틀림", "–"],
  UNKNOWN: ["판정 없음", "?"],
};
const timeFormat = new Intl.DateTimeFormat("ko-KR", {
  month: "numeric", day: "numeric", hour: "2-digit", minute: "2-digit", second: "2-digit",
  hour12: false, timeZone: "Asia/Seoul",
});
const adminRecent = byId("admin-recent");
let adminTimer;
let adminRequest;
let adminSeen;
const adminOpen = new Set();

async function checkAdmin() {
  byId("open-admin").hidden = true;
  try {
    const result = await api("/status");
    byId("open-admin").hidden = !(result?.admin && currentScreen === "done");
  } catch {
    // The dashboard button simply stays hidden.
  }
}

function startAdminDashboard() {
  adminSeen = undefined;
  adminOpen.clear();
  refreshAdminDashboard();
}

function stopAdminDashboard() {
  clearTimeout(adminTimer);
  adminTimer = undefined;
  adminRequest?.abort();
  adminRequest = undefined;
  adminRecent.replaceChildren();
}

async function refreshAdminDashboard() {
  clearTimeout(adminTimer);
  adminRequest?.abort();
  const request = new AbortController();
  adminRequest = request;
  try {
    const response = await fetch("/api/admin/dashboard?hours=" + byId("admin-window").value, {
      cache: "no-store", credentials: "same-origin", signal: request.signal,
    });
    const payload = await response.json().catch(() => null);
    if (!response.ok) throw new ApiError(response.status, payload);
    if (currentScreen !== "admin") return;
    renderAdminDashboard(payload);
    byId("admin-updated").textContent =
      "마지막 갱신 " + timeFormat.format(new Date(payload.generatedAt)) + " · 5초마다 자동으로 갱신돼요.";
  } catch (error) {
    if (request.signal.aborted) return;
    if (error instanceof ApiError && error.status === 401) {
      showScreen("login");
      showNotice("로그인 세션이 만료됐어요. 다시 로그인해 주세요.", "error");
      return;
    }
    if (error instanceof ApiError && error.status === 403) {
      showScreen("done");
      showNotice("관리자 계정만 탐지 대시보드를 볼 수 있어요.", "error");
      return;
    }
    byId("admin-updated").textContent = "대시보드를 불러오지 못했어요. 잠시 후 다시 시도할게요.";
  } finally {
    if (adminRequest === request) adminRequest = undefined;
  }
  if (currentScreen === "admin") adminTimer = setTimeout(refreshAdminDashboard, ADMIN_REFRESH_MS);
}

function el(tag, props = {}, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(props)) {
    if (key === "dataset") Object.assign(node.dataset, value);
    else if (key in node) node[key] = value;
    else node.setAttribute(key, value);
  }
  node.append(...children.filter((child) => child !== null && child !== undefined));
  return node;
}

function percent(part, whole) {
  return whole ? Math.round((part / whole) * 100) + "%" : "0%";
}

function renderAdminDashboard(data) {
  const t = data.totals;
  const tile = (label, value, note) =>
    el("dl", { className: "admin-tile" }, el("dt", {}, label), el("dd", {}, String(value), note ? el("small", {}, note) : null));
  byId("admin-tiles").replaceChildren(
    tile("판정한 로그인", t.analyzed, "비밀번호가 맞은 시도"),
    tile("바로 허용", t.allowed, percent(t.allowed, t.analyzed)),
    tile("추가 인증 요청", t.stepUp, `${t.stepUpVerified}건 이메일 인증 완료`),
    tile("차단", t.restricted, percent(t.restricted, t.analyzed)),
    tile("비밀번호 틀림", t.failedPasswords, "규칙 판정 전 단계"),
  );

  const decisions = [
    ["ALLOW", t.allowed], ["REQUIRE_ADDITIONAL_AUTH", t.stepUp], ["RESTRICT_ACCESS", t.restricted],
  ];
  const decisionBox = byId("admin-decisions");
  if (!t.analyzed) {
    decisionBox.replaceChildren(el("p", { className: "admin-empty" }, "이 기간에 판정한 로그인이 없어요."));
  } else {
    decisionBox.replaceChildren(
      el("div", { className: "decision-bar", role: "img",
        "aria-label": decisions.map(([key, n]) => `${decisionLabels[key][0]} ${n}건`).join(", ") },
        ...decisions.filter(([, n]) => n > 0).map(([key, n]) =>
          el("span", { dataset: { decision: key }, style: `flex: ${n}`, title: `${decisionLabels[key][0]} ${n}건` }))),
      el("ul", { className: "decision-legend" },
        ...decisions.map(([key, n]) => el("li", { dataset: { decision: key } },
          el("i", { "aria-hidden": "true" }), el("span", {}, decisionLabels[key][0]),
          el("b", {}, `${n}건 · ${percent(n, t.analyzed)}`)))),
    );
  }

  const signals = data.signals.filter((signal) => signal.count > 0).sort((a, b) => b.count - a.count);
  const top = signals[0]?.count || 1;
  byId("admin-signals").replaceChildren(...(signals.length
    ? signals.map((signal) => el("li", {},
        el("span", {}, signal.label),
        el("span", { className: "signal-track", title: `${signal.label} ${signal.count}건` },
          el("span", { className: "signal-fill", style: `width: ${(signal.count / top) * 82}%` }),
          el("b", {}, `${signal.count}건`))))
    : [el("li", { className: "admin-empty" }, "이 기간에 잡힌 위험 신호가 없어요.")]));

  const focused = document.activeElement?.closest?.(".admin-row")?.dataset.attemptId;
  const firstLoad = adminSeen === undefined;
  const seen = adminSeen ?? new Set();
  const rows = [];
  for (const attempt of data.recent) {
    const isNew = !firstLoad && !seen.has(attempt.attemptId);
    seen.add(attempt.attemptId);
    rows.push(...adminRows(attempt, isNew));
  }
  adminSeen = seen;
  adminRecent.replaceChildren(...(rows.length ? rows
    : [el("tr", {}, el("td", { colSpan: 7, className: "admin-empty" }, "이 기간에 로그인 시도가 없어요."))]));
  // Every refresh rebuilds the rows; keep keyboard focus on the row it was on.
  if (focused) adminRecent.querySelector(`.admin-row[data-attempt-id="${focused}"]`)?.focus();
}

// V10 scores are tiny probabilities (its step-up cutoff is about 0.003), so a raw "0.00" could hide a score
// over the cutoff. Show the score as a multiple of the cutoff instead; the raw values stay in the tooltip.
function mlLabel(attempt) {
  const ratio = attempt.mlCutoffRatio;
  if (ratio == null) return null;
  const times = ratio >= 10 ? Math.round(ratio).toLocaleString("ko-KR")
    : ratio >= 0.1 ? ratio.toFixed(1)
    : "0.1 미만";
  const over = ratio >= 1;
  const cutoff = attempt.mlScore / ratio;
  return el("span", {
    className: "admin-sub ml-ratio" + (over ? " is-over" : ""),
    title: `ML 점수 ${attempt.mlScore.toPrecision(3)} · 추가 인증 기준 ${cutoff.toPrecision(3)}`,
  }, `ML ${over ? "기준 초과" : "정상"} · ${times}배`);
}

function adminRows(attempt, isNew) {
  const [label, icon] = decisionLabels[attempt.decision] ?? decisionLabels.UNKNOWN;
  const date = new Date(attempt.attemptedAt);
  const open = adminOpen.has(attempt.attemptId);
  const hasReasons = attempt.reasons?.length > 0;
  const decisionNote = attempt.decision === "REQUIRE_ADDITIONAL_AUTH"
    ? (attempt.emailVerified ? "이메일 인증 완료" : "인증 안 함")
    : null;
  const row = el("tr", { className: "admin-row" + (isNew ? " is-new" : ""), dataset: { attemptId: attempt.attemptId } },
    el("td", {}, el("time", { dateTime: attempt.attemptedAt }, Number.isNaN(date.getTime()) ? "-" : timeFormat.format(date))),
    el("td", {}, attempt.email),
    el("td", {}, attempt.network || "위치 정보 없음", el("span", { className: "admin-sub" }, attempt.ipAddress)),
    el("td", {}, attempt.browser || "알 수 없음"),
    el("td", { className: "num" }, attempt.riskScore ?? "-",
      mlLabel(attempt)),
    el("td", {}, el("span", { className: "decision-badge", dataset: { decision: attempt.decision, icon } }, label),
      decisionNote ? el("span", { className: "admin-sub" }, decisionNote) : null),
    el("td", {}, attempt.signals.length
      ? el("div", { className: "signal-chips" }, ...attempt.signals.map((signal) => el("span", {}, signal)))
      : el("span", { className: "admin-sub" }, attempt.decision === "FAILED_PASSWORD" ? "판정 전" : "없음")),
  );
  if (!hasReasons) return [row];

  row.tabIndex = 0;
  row.setAttribute("aria-expanded", String(open));
  const detail = el("tr", { className: "admin-reasons", hidden: !open },
    el("td", { colSpan: 7 }, el("ul", {}, ...attempt.reasons.map((reason) => el("li", {}, reason)))));
  const toggle = () => {
    const expanded = row.getAttribute("aria-expanded") !== "true";
    row.setAttribute("aria-expanded", String(expanded));
    detail.hidden = !expanded;
    if (expanded) adminOpen.add(attempt.attemptId);
    else adminOpen.delete(attempt.attemptId);
  };
  row.addEventListener("click", toggle);
  row.addEventListener("keydown", (event) => {
    if (event.key === "Enter" || event.key === " ") {
      event.preventDefault();
      toggle();
    }
  });
  return [row, detail];
}

byId("open-admin").addEventListener("click", () => showScreen("admin"));
byId("close-admin").addEventListener("click", () => showScreen("done"));
byId("admin-refresh").addEventListener("click", () => refreshAdminDashboard());
byId("admin-window").addEventListener("change", () => startAdminDashboard());

loadDemoLocations();

if (reportToken) {
  showScreen("login-report", { focus: false });
  content.setAttribute("aria-busy", "false");
} else {
  restoreSession();
}
