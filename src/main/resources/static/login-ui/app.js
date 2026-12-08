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
// Every login ends with a passkey (Windows Hello). Learned from the login and status responses.
let passkeyRequired = false;
const NUDGE_DISMISSED_KEY = "passkeyNudgeDismissed";
// Token from the "this wasn't me" link of a new-login notification; read once, then removed from the URL.
const reportToken = new URLSearchParams(location.search).get("report");
if (reportToken) history.replaceState(null, "", location.pathname);

function showNotice(message, tone = "info") {
  notice.textContent = message;
  notice.dataset.tone = tone;
  notice.hidden = !message;
}

function showScreen(id, { email = "", focus = true, method = "EMAIL", passkeySetup = false } = {}) {
  if (["mfa", "passkey", "passkey-setup"].includes(id)) pendingEmail = email || pendingEmail;
  if (currentScreen === "mfa" && id !== "mfa" && id !== "passkey-setup") {
    codeInput.value = "";
    sendCode.textContent = "인증번호 받기";
    pendingEmail = "";
  }
  if (currentScreen === "done" && id !== "done") clearMemberStatus();
  if (id === "passkey") {
    byId("passkey-subtitle").textContent = passkeyRequired
      ? "비밀번호가 맞았어요. 마지막으로 이 노트북의 Windows Hello PIN으로 본인임을 확인해 주세요."
      : "평소와 다른 점이 있어 본인 확인이 필요해요. 이 노트북의 Windows Hello PIN으로 확인해 주세요.";
    byId("passkey-recovery-form").reset();
    byId("passkey-recovery").open = false;
  }
  if (id === "passkey-setup") {
    byId("passkey-setup-step").hidden = false;
    byId("passkey-codes").hidden = true;
    byId("passkey-codes-list").replaceChildren();
    byId("passkey-setup-logout").hidden = false;
  }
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
    applyMfaMethod(method, passkeySetup);
    codeInput.disabled = false;
    verifyCode.disabled = false;
  }
  if (id === "account-settings") byId("totp-tab").hidden = passkeyRequired;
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
function applyMfaMethod(method, passkeySetup = false) {
  mfaMethod = method === "TOTP" ? "TOTP" : "EMAIL";
  const totp = mfaMethod === "TOTP";
  byId("mfa-title").textContent = totp ? "인증 앱 확인" : "이메일 인증";
  byId("mfa-subtitle").textContent = passkeySetup
    ? "아직 등록한 패스키가 없어요. 처음 한 번만 가입한 이메일로 본인 확인을 한 뒤, 이 노트북에 패스키를 등록해요."
    : totp
      ? "인증 앱의 6자리 코드를 입력하세요. 휴대폰이 없으면 복구 코드를 입력할 수 있어요."
      : "가입한 이메일로 인증번호를 받아 로그인을 완료하세요.";
  byId("mfa-code-label").textContent = totp ? "인증 앱 코드 또는 복구 코드" : "인증번호";
  sendCode.hidden = totp;
  codeInput.maxLength = totp ? 20 : 6;
  codeInput.inputMode = totp ? "text" : "numeric";
  if (totp) codeInput.removeAttribute("pattern");
  else codeInput.setAttribute("pattern", "[0-9]{6}");
  verifyCode.textContent = passkeySetup ? "확인하고 패스키 등록으로" : totp ? "확인하고 로그인" : "인증하고 로그인";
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
  if (passkeyRequired) return;
  if (localStorage.getItem(NUDGE_DISMISSED_KEY) === "1") return;
  try {
    const response = await fetch("/api/account/passkeys", { cache: "no-store", credentials: "same-origin" });
    if (!response.ok) return;
    const status = await response.json();
    if (currentScreen === "done") nudge.hidden = status.passkeys.length > 0;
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
  byId("settings-passkey-codes").hidden = true;
  byId("settings-passkey-codes-list").replaceChildren();
  byId("add-passkey-form").reset();
  byId("add-passkey-form").hidden = true;
  byId("add-passkey").textContent = "이 기기에 패스키 추가";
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
    if (attempt.emailVerification === "VERIFIED") labels.push("추가 인증 완료");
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
    if (expected && error.status === 401
      && ["mfa", "passkey", "passkey-setup", "done", "account-settings"].includes(currentScreen)) {
      showScreen("login");
      showNotice("로그인 세션이 만료됐어요. 다시 로그인해 주세요.", "error");
    } else {
      const message = expected ? messages[error.status] || error.message || fallback : error.userMessage || fallback;
      showNotice(message, "error");
    }
  } finally {
    for (const button of buttons) button.disabled = false;
    content.setAttribute("aria-busy", "false");
    busy = false;
  }
}

// --- Passkeys (WebAuthn). The browser asks Windows Hello for the PIN; the server sees only signatures. ---

function fromBase64Url(value) {
  const base64 = value.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(value.length / 4) * 4, "=");
  return Uint8Array.from(atob(base64), (char) => char.charCodeAt(0)).buffer;
}

function toBase64Url(buffer) {
  let binary = "";
  for (const byte of new Uint8Array(buffer)) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

class PasskeyError extends Error {
  constructor(userMessage) {
    super(userMessage);
    this.userMessage = userMessage;
  }
}

function passkeyFailure(error, creating) {
  if (error instanceof ApiError || error instanceof PasskeyError) return error;
  if (error?.name === "NotAllowedError") {
    return new PasskeyError(creating
      ? "Windows Hello 확인이 취소되었거나 시간이 지났어요. 다시 눌러 PIN을 입력해 주세요."
      : "Windows Hello 확인이 취소됐거나, 이 노트북에 이 계정의 패스키가 없어요. "
        + "다시 눌러 PIN을 입력하거나, 다른 노트북이라면 아래 복구 코드를 써 주세요.");
  }
  if (creating && error?.name === "InvalidStateError") {
    return new PasskeyError("이 노트북에는 이미 이 계정의 패스키가 있어요.");
  }
  if (error?.name === "SecurityError") {
    return new PasskeyError("이 주소에서는 패스키를 쓸 수 없어요. http://localhost:8080 으로 접속해 주세요.");
  }
  return new PasskeyError("패스키를 처리하지 못했어요. Windows Hello PIN이 설정되어 있는지 확인해 주세요.");
}

async function requirePlatformAuthenticator() {
  const available = window.PublicKeyCredential
    && await PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable().catch(() => false);
  if (!available) {
    throw new PasskeyError(
      "이 노트북에서 Windows Hello를 쓸 수 없어요. 설정 › 계정 › 로그인 옵션에서 PIN을 먼저 설정해 주세요.");
  }
}

async function createPasskey(code) {
  await requirePlatformAuthenticator();
  const options = await post("/passkey/register/options", code === undefined ? undefined : { code });
  options.challenge = fromBase64Url(options.challenge);
  options.user.id = fromBase64Url(options.user.id);
  options.excludeCredentials = (options.excludeCredentials || [])
    .map((credential) => ({ ...credential, id: fromBase64Url(credential.id) }));
  let credential;
  try {
    credential = await navigator.credentials.create({ publicKey: options });
  } catch (error) {
    throw passkeyFailure(error, true);
  }
  const label = `Windows Hello · ${new Date().toLocaleString("ko-KR", { dateStyle: "short", timeStyle: "short" })}`;
  return post("/passkey/register", {
    publicKey: {
      label,
      credential: {
        id: credential.id,
        rawId: toBase64Url(credential.rawId),
        response: {
          attestationObject: toBase64Url(credential.response.attestationObject),
          clientDataJSON: toBase64Url(credential.response.clientDataJSON),
          transports: credential.response.getTransports ? credential.response.getTransports() : [],
        },
        type: credential.type,
        clientExtensionResults: credential.getClientExtensionResults(),
        authenticatorAttachment: credential.authenticatorAttachment,
      },
    },
  });
}

async function usePasskey() {
  const options = await post("/passkey/options");
  options.challenge = fromBase64Url(options.challenge);
  options.allowCredentials = (options.allowCredentials || [])
    .map((credential) => ({ ...credential, id: fromBase64Url(credential.id) }));
  let credential;
  try {
    credential = await navigator.credentials.get({ publicKey: options });
  } catch (error) {
    throw passkeyFailure(error, false);
  }
  const { response } = credential;
  return post("/passkey/verify", {
    id: credential.id,
    rawId: toBase64Url(credential.rawId),
    response: {
      authenticatorData: toBase64Url(response.authenticatorData),
      clientDataJSON: toBase64Url(response.clientDataJSON),
      signature: toBase64Url(response.signature),
      userHandle: response.userHandle ? toBase64Url(response.userHandle) : null,
    },
    type: credential.type,
    clientExtensionResults: credential.getClientExtensionResults(),
    authenticatorAttachment: credential.authenticatorAttachment,
  });
}

function showCodes(listId, codes) {
  byId(listId).replaceChildren(...codes.map((code) => {
    const item = document.createElement("li");
    item.textContent = code;
    return item;
  }));
}

async function loadPasskeys() {
  byId("passkey-status").textContent = "패스키 목록을 불러오는 중이에요.";
  try {
    const result = await fetch("/api/account/passkeys", { cache: "no-store", credentials: "same-origin" });
    if (!result.ok) throw new ApiError(result.status, null);
    const status = await result.json();
    const items = status.passkeys.map((passkey) => {
      const item = document.createElement("li");
      const name = document.createElement("span");
      name.textContent = passkey.label;
      const when = document.createElement("small");
      when.textContent = passkey.lastUsedAt
        ? `마지막 사용 ${dateFormat.format(new Date(passkey.lastUsedAt))}`
        : `등록 ${dateFormat.format(new Date(passkey.createdAt))}`;
      const remove = document.createElement("button");
      remove.type = "button";
      remove.className = "text-button";
      remove.textContent = "삭제";
      remove.disabled = status.passkeys.length <= 1;
      remove.title = remove.disabled ? "마지막 패스키는 삭제할 수 없어요." : "";
      remove.addEventListener("click", () => deletePasskey(passkey));
      item.append(name, when, remove);
      return item;
    });
    byId("passkey-list").replaceChildren(...items);
    byId("passkey-status").textContent =
      items.length
        ? `등록한 패스키 ${items.length}개 · 남은 복구 코드 ${status.recoveryCodesLeft}개. `
          + (passkeyRequired ? "로그인할 때마다 패스키가 필요해요." : "평소와 다른 로그인은 이메일 대신 패스키로 확인해요.")
        : "등록한 패스키가 없어요. 등록하면 평소와 다른 로그인을 이메일 대신 이 노트북의 Windows Hello PIN으로 확인해요.";
  } catch {
    byId("passkey-status").textContent = "패스키 목록을 불러오지 못했어요. 계정 보안 화면을 다시 열어 주세요.";
  }
}

function deletePasskey(passkey) {
  if (!confirm(`'${passkey.label}' 패스키를 삭제할까요? 다른 기기의 로그인도 모두 끝나요.`)) return;
  run(async () => {
    const csrf = await api("/csrf");
    const response = await fetch("/api/account/passkeys/delete", {
      method: "POST",
      credentials: "same-origin",
      headers: { [csrf.headerName]: csrf.token, "Content-Type": "application/json" },
      body: JSON.stringify({ id: passkey.id }),
    });
    const payload = await response.json().catch(() => null);
    if (!response.ok) throw new ApiError(response.status, payload);
    finishAccountChange(memberEmail, "패스키를 삭제했어요. 다시 로그인해 주세요.");
  }, "패스키를 삭제하지 못했어요.");
}

async function postAccount(path) {
  const csrf = await api("/csrf");
  const response = await fetch("/api/account" + path, {
    method: "POST",
    credentials: "same-origin",
    headers: { [csrf.headerName]: csrf.token },
  });
  const payload = await response.json().catch(() => null);
  if (!response.ok) throw new ApiError(response.status, payload);
  return payload;
}

byId("passkey-verify").addEventListener("click", () => {
  run(async () => {
    const result = await usePasskey();
    if (result?.status !== "AUTHENTICATED") throw new Error("Unexpected passkey response");
    showScreen("done", { email: pendingEmail });
  }, "패스키를 확인하지 못했어요. 다시 시도해 주세요.", {
    429: "인증 시도 횟수를 초과했어요. 잠시 후 다시 시도해 주세요.",
  });
});

byId("passkey-recovery-form").addEventListener("submit", (event) => {
  event.preventDefault();
  const code = byId("passkey-recovery-code").value.trim();
  run(async () => {
    const result = await post("/passkey/recovery", { code });
    if (result?.status !== "PASSKEY_SETUP_REQUIRED") throw new Error("Unexpected recovery response");
    showScreen("passkey-setup");
    showNotice("복구 코드가 확인됐어요. 이 노트북에 새 패스키를 등록해 주세요.");
  }, "복구 코드를 확인하지 못했어요.", {
    429: "인증 시도 횟수를 초과했어요. 잠시 후 다시 시도해 주세요.",
  });
});

byId("passkey-register").addEventListener("click", () => {
  run(async () => {
    const result = await createPasskey();
    if (result?.status !== "AUTHENTICATED") throw new Error("Unexpected registration response");
    showCodes("passkey-codes-list", result.recoveryCodes || []);
    byId("passkey-setup-step").hidden = true;
    byId("passkey-setup-logout").hidden = true;
    byId("passkey-codes").hidden = false;
    byId("passkey-codes-done").focus();
    showNotice("패스키를 등록하고 로그인했어요. 복구 코드를 보관해 주세요.");
  }, "패스키를 등록하지 못했어요. 다시 시도해 주세요.");
});

byId("passkey-codes-done").addEventListener("click", () => showScreen("done", { email: pendingEmail }));

byId("add-passkey").addEventListener("click", () => {
  run(async () => {
    await requirePlatformAuthenticator();
    await postAccount("/passkeys/send-code");
    byId("add-passkey").textContent = "인증번호 다시 받기";
    byId("add-passkey-form").hidden = false;
    byId("add-passkey-code").value = "";
    byId("add-passkey-code").focus();
    showNotice("현재 이메일로 인증번호를 보냈어요. 입력한 뒤 Windows Hello로 등록해 주세요.");
  }, "인증번호를 보내지 못했어요. 잠시 후 다시 시도해 주세요.");
});

byId("add-passkey-form").addEventListener("submit", (event) => {
  event.preventDefault();
  const code = byId("add-passkey-code").value.trim();
  run(async () => {
    const result = await createPasskey(code);
    byId("add-passkey-form").reset();
    byId("add-passkey-form").hidden = true;
    byId("add-passkey").textContent = "이 기기에 패스키 추가";
    if (result?.status !== "AUTHENTICATED") throw new Error("Unexpected registration response");
    if (result.recoveryCodes?.length) {
      showCodes("settings-passkey-codes-list", result.recoveryCodes);
      byId("settings-passkey-codes").hidden = false;
    }
    await loadPasskeys();
    showNotice("패스키를 추가했어요.");
  }, "패스키를 추가하지 못했어요.");
});

byId("new-passkey-codes").addEventListener("click", () => {
  if (!confirm("복구 코드를 새로 발급할까요? 지금 가진 코드는 모두 쓸 수 없게 돼요.")) return;
  run(async () => {
    const result = await postAccount("/passkeys/recovery-codes");
    showCodes("settings-passkey-codes-list", result.recoveryCodes || []);
    byId("settings-passkey-codes").hidden = false;
    await loadPasskeys();
    showNotice("새 복구 코드를 발급했어요. 안전한 곳에 적어 두세요.");
  }, "복구 코드를 발급하지 못했어요.");
});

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
  loadPasskeys();
  loadTotpStatus();
});

byId("totp-nudge-start").addEventListener("click", () => {
  showScreen("account-settings");
  showAccountChange("passkeys");
  loadPasskeys();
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
    if (result?.status === "MFA_REQUIRED") {
      passkeyRequired = Boolean(result.passkeyRequired);
      if (result.method === "PASSKEY") showScreen("passkey", { email: fields.email });
      else showScreen("mfa", { email: fields.email, method: result.method, passkeySetup: result.passkeySetupRequired });
    }
    else if (result?.status === "AUTHENTICATED") {
      passkeyRequired = false; // a login that needs no second step only happens when passkeys are optional
      showScreen("done", { email: fields.email });
    } else throw new Error("Unexpected login response");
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
    if (result?.status === "PASSKEY_SETUP_REQUIRED") showScreen("passkey-setup");
    else if (result?.status === "AUTHENTICATED") showScreen("done", { email: pendingEmail });
    else throw new Error("Unexpected verification response");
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
    passkeyRequired = Boolean(result?.passkeyRequired);
    if (result?.status === "AUTHENTICATED") showScreen("done", { email: result.email, focus: false });
    else if (result?.status === "PASSKEY_SETUP_REQUIRED") {
      showScreen("passkey-setup", { email: result.email, focus: false });
    } else if (result?.status === "MFA_REQUIRED" && result.method === "PASSKEY") {
      showScreen("passkey", { email: result.email, focus: false });
    } else if (result?.status === "MFA_REQUIRED") {
      showScreen("mfa", {
        email: result.email, focus: false, method: result.method, passkeySetup: result.passkeySetupRequired,
      });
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
