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
let mfaMethod = "EMAIL";
let totpEnabled = false;
const NUDGE_DISMISSED_KEY = "totpNudgeDismissed";
// Token from the "this wasn't me" link of a new-login notification; read once, then removed from the URL.
const reportToken = new URLSearchParams(location.search).get("report");
if (reportToken) history.replaceState(null, "", location.pathname);

function showNotice(message, tone = "info") {
  notice.textContent = message;
  notice.dataset.tone = tone;
  notice.hidden = !message;
}

function showScreen(id, { email = "", focus = true, method = "EMAIL" } = {}) {
  if (currentScreen === "mfa" && id !== "mfa") {
    codeInput.value = "";
    sendCode.textContent = "인증번호 받기";
    pendingEmail = "";
  }
  if (currentScreen === "done" && id !== "done") clearMemberStatus();
  if (currentScreen === "account-settings" && id !== "account-settings") resetAccountSettings();
  if (id !== "done" && id !== "account-settings") memberEmail = "";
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
    applyMfaMethod(method);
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
    refreshTotpNudge();
  }
  showNotice("");
  if (focus) byId(id + "-title").focus();
}

// Accounts with an authenticator app confirm logins with it instead of an emailed code.
function applyMfaMethod(method) {
  mfaMethod = method === "TOTP" ? "TOTP" : "EMAIL";
  const totp = mfaMethod === "TOTP";
  byId("mfa-title").textContent = totp ? "인증 앱 확인" : "이메일 인증";
  byId("mfa-subtitle").textContent = totp
    ? "인증 앱의 6자리 코드를 입력하세요. 휴대폰이 없으면 복구 코드를 입력할 수 있어요."
    : "가입한 이메일로 인증번호를 받아 로그인을 완료하세요.";
  byId("mfa-code-label").textContent = totp ? "인증 앱 코드 또는 복구 코드" : "인증번호";
  sendCode.hidden = totp;
  codeInput.maxLength = totp ? 20 : 6;
  codeInput.inputMode = totp ? "text" : "numeric";
  if (totp) codeInput.removeAttribute("pattern");
  else codeInput.setAttribute("pattern", "[0-9]{6}");
  verifyCode.textContent = totp ? "확인하고 로그인" : "인증하고 로그인";
}

function setTotpEnabled(enabled, recoveryCodesLeft = 0) {
  totpEnabled = enabled;
  for (const field of document.querySelectorAll(".totp-field")) {
    field.hidden = !enabled;
    const input = field.querySelector("input");
    input.required = enabled;
    if (!enabled) input.value = "";
  }
  byId("totp-status").textContent = enabled
    ? `인증 앱이 등록되어 있어요. 로그인 추가 인증과 계정 변경에 인증 앱 코드가 필요해요. 남은 복구 코드: ${recoveryCodesLeft}개`
    : "인증 앱을 등록하면 이메일이 해킹되어도 계정을 지킬 수 있어요. 등록하면 추가 인증에 이메일 대신 인증 앱 코드를 써요.";
  byId("start-totp").hidden = enabled;
  byId("totp-disable-form").hidden = !enabled;
  byId("totp-enable-form").hidden = true;
}

async function loadTotpStatus() {
  byId("totp-status").textContent = "인증 앱 상태를 확인하는 중이에요.";
  try {
    const status = await api("/account/totp");
    setTotpEnabled(Boolean(status?.enabled), status?.recoveryCodesLeft ?? 0);
  } catch {
    byId("totp-status").textContent = "인증 앱 상태를 확인하지 못했어요. 계정 보안 화면을 다시 열어 주세요.";
  }
}

// Suggests an authenticator app to members who still rely on email codes alone.
async function refreshTotpNudge() {
  const nudge = byId("totp-nudge");
  nudge.hidden = true;
  if (localStorage.getItem(NUDGE_DISMISSED_KEY) === "1") return;
  try {
    const status = await api("/account/totp");
    if (currentScreen === "done") nudge.hidden = Boolean(status?.enabled);
  } catch {
    // The nudge is optional; the history request reports session problems.
  }
}

function resetTotp() {
  byId("totp-enable-form").reset();
  byId("totp-enable-form").hidden = true;
  byId("totp-disable-form").reset();
  byId("totp-secret").textContent = "";
  byId("totp-link").href = "#";
  byId("totp-recovery-list").replaceChildren();
  byId("totp-recovery").hidden = true;
  setRecoveryLock(false);
}

// After enrolment the server has ended every session, this one included, so
// only "codes saved, log in again" may lead away from the recovery codes.
function setRecoveryLock(locked) {
  document.querySelector("#account-settings .tabs").hidden = locked;
  byId("close-account-settings").hidden = locked;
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
  resetTotp();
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

async function api(path, options = {}) {
  const response = await fetch("/api/auth" + path, {
    cache: "no-store",
    credentials: "same-origin",
    ...options,
    headers: { ...deviceHeaders(), ...options.headers },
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
    if (expected && error.status === 401 && ["mfa", "done", "account-settings"].includes(currentScreen)) {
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

byId("open-account-settings").addEventListener("click", () => {
  showScreen("account-settings");
  loadTotpStatus();
});

byId("totp-nudge-start").addEventListener("click", () => {
  showScreen("account-settings");
  showAccountChange("totp");
  loadTotpStatus();
});

byId("totp-nudge-later").addEventListener("click", () => {
  localStorage.setItem(NUDGE_DISMISSED_KEY, "1");
  byId("totp-nudge").hidden = true;
  byId("open-account-settings").focus();
});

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
  const { code, newPassword, confirmation, totpCode } = Object.fromEntries(new FormData(passwordChangeForm));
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
    const body = totpEnabled ? { code, newPassword, totpCode: totpCode.trim() } : { code, newPassword };
    const result = await post("/account/password/change", body);
    if (result?.status !== "RELOGIN_REQUIRED") throw new Error("Unexpected change response");
    finishAccountChange(memberEmail, "비밀번호가 바뀌었어요. 새 비밀번호로 로그인해 주세요.");
  }, "비밀번호를 변경하지 못했어요. 인증번호를 확인해 주세요.", {
    429: "인증 시도 횟수를 초과했어요. 잠시 후 다시 시도해 주세요.",
  });
});

emailChangeForms[0].addEventListener("submit", (event) => {
  event.preventDefault();
  const newEmail = byId("new-account-email").value.trim();
  const totpCode = byId("email-change-totp").value.trim();
  run(async () => {
    const result = await post("/account/email/send", totpEnabled ? { newEmail, totpCode } : { newEmail });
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

byId("start-totp").addEventListener("click", () => {
  run(async () => {
    const setup = await post("/account/totp/start");
    if (setup?.status !== "TOTP_SETUP_STARTED") throw new Error("Unexpected setup response");
    resetPasswordChange();
    resetEmailChange();
    byId("totp-secret").textContent = setup.secret.replace(/(.{4})/g, "$1 ").trim();
    byId("totp-link").href = setup.otpauthUri;
    byId("start-totp").textContent = "새 키로 다시 시작";
    byId("totp-enable-form").hidden = false;
    byId("totp-email-code").focus();
    showNotice("현재 이메일로 인증번호를 보냈어요. 인증 앱에 키를 추가한 뒤 두 코드를 입력해 주세요.");
  }, "인증 앱 등록을 시작하지 못했어요. 잠시 후 다시 시도해 주세요.");
});

byId("totp-enable-form").addEventListener("submit", (event) => {
  event.preventDefault();
  const { emailCode, appCode } = Object.fromEntries(new FormData(event.currentTarget));
  run(async () => {
    const result = await post("/account/totp/enable", { emailCode, appCode });
    if (result?.status !== "RELOGIN_REQUIRED" || !Array.isArray(result.recoveryCodes)) {
      throw new Error("Unexpected enable response");
    }
    byId("totp-enable-form").hidden = true;
    byId("start-totp").hidden = true;
    byId("totp-status").textContent = "인증 앱을 등록했어요. 보안을 위해 이 기기를 포함한 모든 로그인이 끝났어요.";
    setRecoveryLock(true);
    const items = result.recoveryCodes.map((code) => {
      const item = document.createElement("li");
      item.textContent = code;
      return item;
    });
    byId("totp-recovery-list").replaceChildren(...items);
    byId("totp-recovery").hidden = false;
    byId("totp-recovery-done").focus();
  }, "인증 앱을 등록하지 못했어요. 이메일 인증번호와 앱 코드를 확인해 주세요.", {
    429: "인증 시도 횟수를 초과했어요. 잠시 후 다시 시도해 주세요.",
  });
});

byId("totp-recovery-done").addEventListener("click", () => {
  finishAccountChange(memberEmail, "인증 앱을 등록했어요. 다시 로그인해 주세요.");
});

byId("totp-disable-form").addEventListener("submit", (event) => {
  event.preventDefault();
  const code = byId("totp-disable-code").value.trim();
  run(async () => {
    const result = await post("/account/totp/disable", { code });
    if (result?.status !== "RELOGIN_REQUIRED") throw new Error("Unexpected disable response");
    finishAccountChange(memberEmail, "인증 앱 등록을 해제했어요. 다시 로그인해 주세요.");
  }, "인증 앱 등록을 해제하지 못했어요. 코드를 확인해 주세요.", {
    429: "인증 시도 횟수를 초과했어요. 잠시 후 다시 시도해 주세요.",
  });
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

byId("login-form").addEventListener("submit", (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  const fields = Object.fromEntries(new FormData(form));
  fields.email = fields.email.trim();

  run(async () => {
    const result = await post("/login", fields, true);
    byId("login-password").value = "";
    if (result?.status === "MFA_REQUIRED") showScreen("mfa", { email: fields.email, method: result.method });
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
  const totp = mfaMethod === "TOTP";
  run(async () => {
    const result = await post(totp ? "/totp/verify" : "/email/verify", { code });
    if (result?.status !== "AUTHENTICATED") throw new Error("Unexpected verification response");
    showScreen("done", { email: pendingEmail });
  }, totp
    ? "인증 앱 확인을 완료하지 못했어요. 코드를 확인해 주세요."
    : "이메일 인증을 완료하지 못했어요. 인증번호를 확인해 주세요.");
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
    else if (result?.status === "MFA_REQUIRED") {
      showScreen("mfa", { email: result.email, focus: false, method: result.method });
    }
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

if (reportToken) {
  showScreen("login-report", { focus: false });
  content.setAttribute("aria-busy", "false");
} else {
  restoreSession();
}
