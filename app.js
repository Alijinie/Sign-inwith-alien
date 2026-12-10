import { assertSecureContext, createPkce } from "./pkce.js";
import {
  ApiError,
  exchangeCode,
  getConfig,
  getUserInfo,
  isStaticFallbackError,
  verifyJwt
} from "./api.js";
import { STATIC_CONFIG } from "./static-config.js";
import { createStaticApi } from "./static-api.js";
import { decodeJwt, formatExpiry } from "./jwt.js";
import { CODE_SNIPPETS } from "./snippets.js";
import {
  $$,
  announce,
  formatTime,
  initCopyButtons,
  log,
  renderJson,
  setBadge,
  setStatus
} from "./ui.js";

const STORAGE_KEYS = {
  provider: "alien-lab.provider",
  flow: "alien-lab.flow",
  session: "alien-lab.session"
};
const POLL_INTERVAL_MS = 3000;
const MAX_POLL_FAILURES = 3;
const narrowViewQuery = window.matchMedia?.("(max-width: 760px)");

const state = {
  config: null,
  apiMode: null,
  apiClient: null,
  providerAddress: "",
  flow: null,
  session: null,
  maxStep: 1,
  activeStep: 1,
  snippet: "frontend",
  polling: {
    active: false,
    timer: null,
    countdown: null,
    controller: null,
    count: 0,
    failures: 0,
    lastStatus: null
  }
};

const el = {};

function cacheElements() {
  const ids = [
    "apiStatus",
    "serverInfo",
    "configError",
    "provider",
    "providerHint",
    "useDemoProvider",
    "origin",
    "startFlow",
    "pkceStatus",
    "pkceVerifier",
    "pkceChallenge",
    "pkceState",
    "pkceNonce",
    "authParamsBody",
    "authUrlPreview",
    "regeneratePkce",
    "generateQr",
    "authorizeRequest",
    "qrContainer",
    "deepLink",
    "openDeepLink",
    "pollBadge",
    "pollMeta",
    "pollError",
    "pollTimeline",
    "authorizeResponse",
    "pollResponse",
    "stopPolling",
    "retryAuthorize",
    "toExchange",
    "authCodeWrap",
    "authCode",
    "exchangeStatus",
    "tokenRequest",
    "exchangeBtn",
    "tokenSummary",
    "tokenResponse",
    "idTokenDecoded",
    "accessTokenDecoded",
    "verifyBtn",
    "verifyStatus",
    "verifyChecks",
    "verifiedDetails",
    "verifiedJson",
    "verifyRaw",
    "userinfoBtn",
    "userinfoResult",
    "logoutBtn",
    "sessionCard",
    "sessionStatusBadge",
    "sessionSub",
    "sessionIssuer",
    "sessionExpiry",
    "sessionNote",
    "reverifyBtn",
    "sideLogout",
    "log",
    "clearLog",
    "codeBox"
  ];
  for (const id of ids) el[id] = document.getElementById(id);
  el.steps = $$(".step-panel");
  el.stepChips = $$("[data-step-target]");
  el.codeTabs = $$("[data-code]");
  el.viewTabs = $$("[data-view-target]");
  el.layout = document.querySelector(".layout");
}

async function init() {
  cacheElements();
  initCopyButtons();
  bindEvents();
  renderOrigin();
  updateProviderHint();
  showSnippet("frontend");
  setMaxStep(1);
  setActiveStep(1);
  setView("flow");
  loadProvider();
  log("Alien Sign-In Lab ready. This app uses the live Alien SSO API.", "info");

  try {
    assertSecureContext();
  } catch (error) {
    handleConfigFailure(error);
    return;
  }

  try {
    const config = await getConfig();
    state.apiMode = "server";
    state.apiClient = {
      exchange: exchangeCode,
      verify: verifyJwt,
      userinfo: getUserInfo
    };
    applyConfig(config);
  } catch (error) {
    if (isStaticFallbackError(error)) {
      state.apiMode = "static";
      state.apiClient = createStaticApi({ config: STATIC_CONFIG });
      applyConfig(STATIC_CONFIG);
      log(
        "Static deployment detected: token exchange, UserInfo, and JWKS verification run in this browser.",
        "info"
      );
    } else {
      handleConfigFailure(error);
      return;
    }
  }

  const restoredSession = restoreSession();
  if (!restoredSession) restoreFlow();
  log("Flow state is kept in this tab. Starting a new flow clears the previous session.", "info");
}

function bindEvents() {
  el.provider.addEventListener("input", () => {
    state.providerAddress = el.provider.value.trim();
    el.provider.removeAttribute("aria-invalid");
    updateProviderHint();
  });
  el.provider.addEventListener("blur", () => {
    const provider = el.provider.value.trim();
    if (provider) saveProvider(provider);
  });
  el.useDemoProvider.addEventListener("click", useDemoProvider);
  el.startFlow.addEventListener("click", () => {
    void startFlow();
  });
  el.regeneratePkce.addEventListener("click", () => {
    void regeneratePkce();
  });
  el.generateQr.addEventListener("click", () => {
    void requestAuthorize();
  });
  el.stopPolling.addEventListener("click", stopPollingByUser);
  el.retryAuthorize.addEventListener("click", () => {
    void retryAuthorize();
  });
  el.toExchange.addEventListener("click", continueToExchange);
  el.exchangeBtn.addEventListener("click", () => {
    void exchangeTokens();
  });
  el.verifyBtn.addEventListener("click", () => {
    void verifyIdentity();
  });
  el.reverifyBtn.addEventListener("click", () => {
    void verifyIdentity();
  });
  el.userinfoBtn.addEventListener("click", () => {
    void checkUserInfo();
  });
  el.logoutBtn.addEventListener("click", signOut);
  el.sideLogout.addEventListener("click", signOut);
  el.clearLog.addEventListener("click", () => {
    el.log.replaceChildren();
    log("Activity log cleared.", "info");
  });
  for (const tab of el.codeTabs) {
    tab.addEventListener("click", () => showSnippet(tab.dataset.code));
  }
  for (const tab of el.viewTabs) {
    tab.addEventListener("click", () => setView(tab.dataset.viewTarget));
  }
  narrowViewQuery?.addEventListener("change", () => setView("flow"));
  for (const chip of el.stepChips) {
    chip.addEventListener("click", () => {
      const step = Number(chip.dataset.stepTarget);
      if (step > state.maxStep) return;
      setActiveStep(step);
      setView("flow");
      scrollToStep(step);
    });
  }
}

function applyConfig(config) {
  state.config = config;
  el.configError.hidden = true;
  el.startFlow.disabled = false;
  el.useDemoProvider.disabled = !config.demoProviderAddress;
  el.useDemoProvider.hidden = !config.demoProviderAddress;
  if (!el.provider.value.trim() && config.demoProviderAddress) {
    el.provider.value = config.demoProviderAddress;
  }
  state.providerAddress = el.provider.value.trim();
  updateProviderHint();

  if (state.apiMode === "static") {
    setBadge(el.apiStatus, "success", "Static · direct API");
    el.serverInfo.textContent = `Direct browser flow · issuer ${config.issuer} · provider must allow ${location.origin}`;
    el.serverInfo.dataset.tone = "info";
    log(
      `Static deployment: direct calls to ${config.issuer}; the provider must allow origin ${location.origin}.`,
      "info"
    );
  } else if (config.discoveryOk) {
    setBadge(el.apiStatus, "success", "Live API ready");
    el.serverInfo.textContent = `Discovery OK · issuer ${config.issuer} · endpoints loaded${config.providerRestricted ? " · provider allowlist active" : ""}`;
    el.serverInfo.dataset.tone = "success";
    log(`Discovery loaded from ${config.endpoints.discovery}`, "success");
  } else {
    setBadge(el.apiStatus, "warning", "Discovery fallback");
    el.serverInfo.textContent = `Discovery failed (${config.discoveryError ?? "unknown error"}). Fallback endpoints are in use.${config.providerRestricted ? " Provider allowlist active." : ""}`;
    el.serverInfo.dataset.tone = "warning";
    log(`Discovery fallback in use: ${config.discoveryError ?? "unknown error"}`, "warning");
  }
  log(`SSO base URL: ${config.ssoBaseUrl}`, "info");
}

function handleConfigFailure(error) {
  const message = error?.message ? String(error.message) : String(error);
  const isLocal =
    location.hostname === "localhost" ||
    location.hostname === "127.0.0.1" ||
    location.hostname === "::1";
  setBadge(el.apiStatus, "error", "Not ready");
  el.startFlow.disabled = true;
  el.serverInfo.textContent = "App configuration could not be loaded.";
  el.serverInfo.dataset.tone = "error";
  el.configError.hidden = false;
  setStatus(
    el.configError,
    `${message}${
      location.protocol === "file:"
        ? " Serve this folder over http://localhost or HTTPS."
        : isLocal
          ? " Start the app with npm start and open the http://localhost URL it prints."
          : " Reload the page or check your connection."
    }`,
    "error"
  );
  log(`Startup failed: ${message}`, "error");
}

function renderOrigin() {
  el.origin.value =
    location.origin && location.origin !== "null"
      ? location.origin
      : "file:// (not a secure context)";
}

function updateProviderHint() {
  const value = el.provider.value.trim();
  let text;
  if (!value) {
    text =
      state.apiMode === "static"
        ? `Create a provider in dev.alien.org that allows ${location.origin}, then paste its address.`
        : "Paste the provider address from dev.alien.org, or use the Alien demo provider.";
  } else if (/^[0-9a-f]{32}$/i.test(value)) {
    text = "Looks like a 32-character provider address. The live API validates it when the flow starts.";
  } else {
    text = "Provider addresses are usually 32 hex characters. The live API makes the final decision.";
  }
  if (state.apiMode === "static" && value) {
    text += ` Allowed origin for this deployment: ${location.origin}.`;
  }
  if (state.config?.providerRestricted) {
    text += " This deployment enforces a provider allowlist.";
  }
  el.providerHint.textContent = text;
  el.providerHint.dataset.tone = "muted";
}

function useDemoProvider() {
  const demo = state.config?.demoProviderAddress;
  if (!demo) {
    log("No demo provider is configured for this deployment.", "warning");
    return;
  }
  el.provider.value = demo;
  state.providerAddress = demo;
  el.provider.removeAttribute("aria-invalid");
  updateProviderHint();
  saveProvider(demo);
  el.provider.focus();
  el.provider.select();
  log("Demo provider address filled in.", "info");
}

async function startFlow() {
  el.startFlow.disabled = true;
  try {
    await prepareFlow({ activate: true });
  } finally {
    el.startFlow.disabled = !state.config;
  }
}

async function regeneratePkce() {
  el.regeneratePkce.disabled = true;
  const hadFlow = Boolean(state.flow);
  try {
    const ready = await prepareFlow({ activate: true });
    if (ready && hadFlow) {
      log("Previous PKCE values and deep link were discarded.", "warning");
    }
  } finally {
    el.regeneratePkce.disabled = false;
  }
}

async function prepareFlow({ activate }) {
  if (!state.config) {
    setStatus(
      el.providerHint,
      "App configuration is unavailable. Reload the page and try again.",
      "error"
    );
    return false;
  }

  const provider = el.provider.value.trim();
  if (!provider) {
    el.provider.setAttribute("aria-invalid", "true");
    setStatus(
      el.providerHint,
      "Enter a provider address, or choose the Alien demo provider.",
      "error"
    );
    el.provider.focus();
    return false;
  }
  if (provider.length > 128 || !/^[\x21-\x7E]+$/.test(provider)) {
    el.provider.setAttribute("aria-invalid", "true");
    setStatus(
      el.providerHint,
      "Use printable ASCII characters only, with a maximum length of 128.",
      "error"
    );
    el.provider.focus();
    return false;
  }

  el.provider.setAttribute("aria-invalid", "false");
  state.providerAddress = provider;
  saveProvider(provider);

  if (state.session) {
    clearSessionState();
    log("The previous session was cleared before starting a new flow.", "info");
  }

  resetFlowUi();

  try {
    const pkce = await createPkce();
    const flow = {
      providerAddress: provider,
      verifier: pkce.verifier,
      challenge: pkce.challenge,
      authState: pkce.state,
      nonce: pkce.nonce,
      createdAt: Date.now(),
      authorizeAttempted: false,
      authorizeResponse: null,
      deepLink: null,
      pollingCode: null,
      expiresAt: null,
      code: null,
      tokens: null
    };
    flow.authUrl = buildAuthorizeUrl(flow);
    state.flow = flow;
    renderPkce(flow);
    renderAuthParams(flow);
    saveFlow();
    setMaxStep(2);
    setActiveStep(2);
    if (activate) scrollToStep(2);
    log(
      `PKCE generated locally: verifier ${flow.verifier.length} chars, SHA-256 challenge, state, and nonce.`,
      "success"
    );
    announce("PKCE values generated. Next, generate the deep link and QR code.");
    return true;
  } catch (error) {
    setStatus(el.pkceStatus, `Could not generate PKCE values: ${error.message}`, "error");
    log(`PKCE generation failed: ${error.message}`, "error");
    return false;
  }
}

function buildAuthorizeUrl(flow) {
  const url = new URL(state.config.endpoints.authorization);
  const params = {
    client_id: flow.providerAddress,
    response_type: "code",
    response_mode: "json",
    scope: "openid",
    code_challenge: flow.challenge,
    code_challenge_method: "S256",
    state: flow.authState,
    nonce: flow.nonce
  };
  for (const [name, value] of Object.entries(params)) {
    url.searchParams.set(name, value);
  }
  return url.toString();
}

function renderPkce(flow) {
  el.pkceVerifier.textContent = flow.verifier;
  el.pkceChallenge.textContent = flow.challenge;
  el.pkceState.textContent = flow.authState;
  el.pkceNonce.textContent = flow.nonce;
  el.authUrlPreview.textContent = flow.authUrl;
  setStatus(
    el.pkceStatus,
    `Generated locally. Verifier ${flow.verifier.length} chars · challenge ${flow.challenge.length} chars · state and nonce ${flow.authState.length} chars.`,
    "success"
  );
}

function renderAuthParams(flow) {
  const params = [
    ["client_id", flow.providerAddress],
    ["response_type", "code"],
    ["response_mode", "json"],
    ["scope", "openid"],
    ["code_challenge_method", "S256"],
    ["code_challenge", flow.challenge],
    ["state", flow.authState],
    ["nonce", flow.nonce]
  ];
  el.authParamsBody.replaceChildren();
  for (const [name, value] of params) {
    const row = document.createElement("tr");
    const header = document.createElement("th");
    header.scope = "row";
    const headerCode = document.createElement("code");
    headerCode.textContent = name;
    header.append(headerCode);
    const cell = document.createElement("td");
    const valueCode = document.createElement("code");
    valueCode.textContent = value;
    cell.append(valueCode);
    row.append(header, cell);
    el.authParamsBody.append(row);
  }
}

async function requestAuthorize() {
  const provider = el.provider.value.trim();
  if (
    !state.flow ||
    state.flow.providerAddress !== provider ||
    state.flow.authorizeAttempted ||
    state.flow.authorizeResponse ||
    state.flow.code
  ) {
    const prepared = await prepareFlow({ activate: false });
    if (!prepared) return;
  }

  const flow = state.flow;
  if (!flow) return;

  clearPollingTimers();
  state.polling.active = false;
  state.polling.lastStatus = null;
  flow.authorizeAttempted = true;
  flow.authorizeResponse = null;
  flow.deepLink = null;
  flow.pollingCode = null;
  flow.expiresAt = null;
  flow.code = null;
  flow.pollResponse = null;
  saveFlow();

  el.authCodeWrap.hidden = true;
  el.authCode.textContent = "—";
  el.toExchange.disabled = true;
  el.pollTimeline.replaceChildren();
  el.pollResponse.textContent = "—";
  el.pollError.hidden = true;
  el.pollError.textContent = "";
  el.stopPolling.disabled = true;
  el.retryAuthorize.disabled = true;
  el.generateQr.disabled = true;
  el.regeneratePkce.disabled = true;
  setDeepLink(null);
  renderQrPlaceholder("Requesting a deep link…");
  setBadge(el.pollBadge, "info", "Requesting");
  el.pollMeta.textContent = "Calling /oauth/authorize…";
  renderAuthorizeRequest(flow);
  setMaxStep(3);
  setActiveStep(3);
  scrollToStep(3);

  try {
    const response = await fetch(flow.authUrl, {
      headers: { Accept: "application/json" },
      signal: AbortSignal.timeout(20000)
    });
    const data = await readJsonResponse(response);
    if (state.flow !== flow) {
      log("An authorize response arrived after the flow changed; it was ignored.", "warning");
      return;
    }
    if (!response.ok) throw new Error(describeHttpError(response, data));
    if (
      !data ||
      typeof data.deep_link !== "string" ||
      typeof data.polling_code !== "string"
    ) {
      throw new Error("The authorize response is missing deep_link or polling_code.");
    }
    let deepLink;
    try {
      deepLink = new URL(data.deep_link);
    } catch {
      throw new Error("The authorize response returned an invalid deep link.");
    }
    if (deepLink.protocol !== "https:") {
      throw new Error("The authorize response returned a non-HTTPS deep link.");
    }

    const expiresAt = toEpochSeconds(data.expired_at);
    flow.authorizeResponse = data;
    flow.deepLink = data.deep_link;
    flow.pollingCode = data.polling_code;
    flow.expiresAt = expiresAt ?? Math.floor(Date.now() / 1000) + 600;
    if (expiresAt === null) {
      log(
        "The authorize response did not include expired_at; using a 10-minute local timer.",
        "warning"
      );
    }
    renderAuthorizeState(flow);
    saveFlow();
    el.pollError.hidden = true;
    startPolling();
    log("Deep link created. Scan the QR code and approve in Alien.", "success");
    announce("Deep link ready. Scan the QR code with Alien and approve the sign-in.");
  } catch (error) {
    if (state.flow !== flow) {
      log("An authorize error arrived after the flow changed; it was ignored.", "warning");
      return;
    }
    clearPollingTimers();
    state.polling.active = false;
    setBadge(el.pollBadge, "error", "Failed");
    el.pollMeta.textContent = "No active deep link";
    renderQrPlaceholder("No active deep link. Retry to generate a fresh one.");
    const originHint = /origin not allowed/i.test(error.message)
      ? " Add this site's origin to the provider in the Alien Dev Portal."
      : "";
    el.pollError.hidden = false;
    setStatus(el.pollError, `Authorize request failed: ${error.message}${originHint}`, "error");
    log(`Authorize request failed: ${error.message}${originHint}`, "error");
  } finally {
    if (state.flow === flow) {
      el.generateQr.disabled = false;
      el.regeneratePkce.disabled = false;
      el.retryAuthorize.disabled = false;
      if (!state.polling.active) el.stopPolling.disabled = true;
    }
  }
}

async function retryAuthorize() {
  el.retryAuthorize.disabled = true;
  try {
    const prepared = await prepareFlow({ activate: false });
    if (prepared) await requestAuthorize();
  } finally {
    el.retryAuthorize.disabled = false;
  }
}

function renderAuthorizeRequest(flow) {
  el.authorizeRequest.textContent = `GET ${flow.authUrl}\nAccept: application/json`;
}

function renderAuthorizeState(flow) {
  renderAuthorizeRequest(flow);
  renderJson(el.authorizeResponse, flow.authorizeResponse);
  setDeepLink(flow.deepLink);
  renderQr(flow.deepLink);
  el.stopPolling.disabled = false;
  el.retryAuthorize.disabled = false;
  el.pollError.hidden = true;
  if (flow.code) showAuthorizationCode(flow.code);
}

function setDeepLink(value) {
  el.deepLink.value = typeof value === "string" ? value : "";
  if (isHttpsUrl(value)) {
    el.openDeepLink.href = value;
    el.openDeepLink.removeAttribute("aria-disabled");
  } else {
    el.openDeepLink.removeAttribute("href");
    el.openDeepLink.setAttribute("aria-disabled", "true");
  }
}

function isHttpsUrl(value) {
  if (typeof value !== "string" || !value) return false;
  try {
    return new URL(value).protocol === "https:";
  } catch {
    return false;
  }
}

function renderQr(deepLink) {
  if (!isHttpsUrl(deepLink)) {
    renderQrPlaceholder("Generate a deep link to show a QR code.");
    return;
  }
  const QrCode = globalThis.QRCode;
  if (typeof QrCode !== "function") {
    renderQrPlaceholder("QR library unavailable. Use the deep link below.");
    return;
  }
  el.qrContainer.replaceChildren();
  try {
    new QrCode(el.qrContainer, {
      text: deepLink,
      width: 220,
      height: 220,
      correctLevel: QrCode.CorrectLevel.M,
      colorDark: "#0b1020",
      colorLight: "#ffffff"
    });
    el.qrContainer.setAttribute("role", "img");
    el.qrContainer.setAttribute("aria-label", "QR code for the Alien sign-in deep link");
    const image = el.qrContainer.querySelector("img");
    if (image) image.alt = "";
  } catch (error) {
    renderQrPlaceholder("Could not render the QR code. Use the deep link below.");
    log(`QR rendering failed: ${error.message}`, "error");
  }
}

function renderQrPlaceholder(message) {
  el.qrContainer.replaceChildren();
  const text = document.createElement("p");
  text.className = "qr-placeholder";
  text.textContent = message;
  el.qrContainer.append(text);
  el.qrContainer.setAttribute("role", "img");
  el.qrContainer.setAttribute("aria-label", message);
}

function startPolling() {
  if (!state.flow?.pollingCode) return;
  clearPollingTimers();
  state.polling.active = true;
  state.polling.count = 0;
  state.polling.failures = 0;
  state.polling.lastStatus = null;
  setBadge(el.pollBadge, "info", "Polling");
  el.stopPolling.disabled = false;
  updatePollMeta();
  state.polling.countdown = setInterval(updatePollMeta, 1000);
  void pollOnce();
}

async function pollOnce() {
  if (!state.polling.active || !state.flow?.pollingCode) return;
  const pollingCode = state.flow.pollingCode;
  if (isAuthorizeExpired()) {
    handleExpired();
    return;
  }

  state.polling.count += 1;
  updatePollMeta();

  const controller = new AbortController();
  state.polling.controller = controller;
  const signal =
    typeof AbortSignal.any === "function"
      ? AbortSignal.any([controller.signal, AbortSignal.timeout(15000)])
      : controller.signal;

  let response;
  try {
    response = await fetch(ssoEndpoint("/oauth/poll"), {
      method: "POST",
      headers: {
        Accept: "application/json",
        "Content-Type": "application/json"
      },
      body: JSON.stringify({ polling_code: pollingCode }),
      signal
    });
  } catch (error) {
    if (!state.polling.active || state.flow?.pollingCode !== pollingCode) return;
    const message =
      error?.name === "TimeoutError" || error?.name === "AbortError"
        ? "Poll request timed out"
        : `Poll request failed: ${error.message}`;
    handlePollFailure(message);
    return;
  }

  if (!state.polling.active || state.flow?.pollingCode !== pollingCode) return;
  state.polling.controller = null;
  const data = await readJsonResponse(response);
  if (!state.polling.active || state.flow?.pollingCode !== pollingCode) return;
  renderJson(el.pollResponse, data);

  if (!response.ok) {
    handlePollFailure(describeHttpError(response, data));
    return;
  }

  const status = typeof data?.status === "string" ? data.status : "";
  if (!status) {
    handlePollFailure("Poll response is missing status");
    return;
  }
  if (data.iss !== undefined && data.iss !== state.config.issuer) {
    failPolling(`The poll response issuer is unexpected: ${String(data.iss)}.`);
    return;
  }

  const tone =
    status === "authorized" ? "success" : status === "pending" ? "info" : "warning";
  if (status !== state.polling.lastStatus) {
    log(`Polling status: ${status}`, tone === "info" ? "info" : tone);
    state.polling.lastStatus = status;
  }
  addTimeline(status, tone);

  if (status === "pending") {
    state.polling.failures = 0;
    setBadge(el.pollBadge, "info", "Pending");
    updatePollMeta();
    state.polling.timer = setTimeout(() => {
      void pollOnce();
    }, POLL_INTERVAL_MS);
    return;
  }

  if (status === "authorized") {
    if (data.state !== state.flow.authState) {
      failPolling(
        "The poll response state does not match the state generated for this flow."
      );
      return;
    }
    if (
      typeof data.authorization_code !== "string" ||
      data.authorization_code.length === 0
    ) {
      failPolling("The authorized response is missing an authorization code.");
      return;
    }

    state.polling.failures = 0;
    state.flow.pollResponse = data;
    state.flow.code = data.authorization_code;
    saveFlow();
    stopPolling("Approved — authorization code received", {
      tone: "success",
      badge: "Approved"
    });
    showAuthorizationCode(data.authorization_code);
    el.pollError.hidden = true;
    el.pollError.textContent = "";
    log("Authorization approved. Authorization code received.", "success");
    announce(
      "Approved. Authorization code received. Continue to the token exchange."
    );
    return;
  }

  if (["rejected", "denied", "expired"].includes(status)) {
    failPolling(`Approval ended with status "${status}".`);
    return;
  }

  failPolling(`Unexpected poll status "${status}".`);
}

function handlePollFailure(message) {
  state.polling.failures += 1;
  if (state.polling.failures >= MAX_POLL_FAILURES) {
    failPolling(message);
    return;
  }
  setBadge(el.pollBadge, "warning", "Retrying");
  log(
    `Poll failed (${state.polling.failures}/${MAX_POLL_FAILURES}): ${message}`,
    "warning"
  );
  state.polling.timer = setTimeout(() => {
    void pollOnce();
  }, POLL_INTERVAL_MS);
}

function failPolling(message) {
  stopPolling("Polling stopped", { tone: "error", badge: "Failed" });
  el.pollError.hidden = false;
  setStatus(
    el.pollError,
    `${message} Generate a new deep link to retry.`,
    "error"
  );
  el.retryAuthorize.disabled = false;
  log(`Polling failed: ${message}`, "error");
}

function handleExpired() {
  if (!state.polling.active) return;
  stopPolling("Deep link expired", { tone: "warning", badge: "Expired" });
  el.pollError.hidden = false;
  setStatus(
    el.pollError,
    "The deep link expired before approval. Generate a fresh PKCE pair and a new deep link.",
    "warning"
  );
  el.retryAuthorize.disabled = false;
  log("Deep link expired before approval.", "warning");
  announce("The deep link expired. Generate a new one to continue.");
}

function stopPollingByUser() {
  if (!state.polling.active) return;
  stopPolling("Polling stopped by you", { tone: "warning", badge: "Stopped" });
  el.pollError.hidden = false;
  setStatus(
    el.pollError,
    "Polling stopped. The deep link may still be valid until it expires. Retry to generate a new PKCE pair and deep link.",
    "info"
  );
  log("Polling stopped by user.", "info");
  announce("Polling stopped.");
}

function stopPolling(meta, { tone = "neutral", badge = "Idle" } = {}) {
  state.polling.active = false;
  clearPollingTimers();
  el.pollMeta.textContent = meta;
  setBadge(el.pollBadge, tone, badge);
  el.stopPolling.disabled = true;
}

function clearPollingTimers() {
  if (state.polling.timer) {
    clearTimeout(state.polling.timer);
    state.polling.timer = null;
  }
  if (state.polling.countdown) {
    clearInterval(state.polling.countdown);
    state.polling.countdown = null;
  }
  if (state.polling.controller) {
    state.polling.controller.abort();
    state.polling.controller = null;
  }
}

function updatePollMeta() {
  if (!state.polling.active) return;
  if (isAuthorizeExpired()) {
    handleExpired();
    return;
  }
  const count = state.polling.count;
  const expiry = state.flow?.expiresAt
    ? `expires in ${formatExpiry(state.flow.expiresAt)}`
    : "expiry unknown";
  el.pollMeta.textContent = `Polling every 3 s · ${count} poll${count === 1 ? "" : "s"} · ${expiry}`;
}

function isAuthorizeExpired() {
  return Boolean(
    state.flow?.expiresAt &&
      !state.flow.code &&
      Date.now() >= state.flow.expiresAt * 1000
  );
}

function addTimeline(status, tone) {
  const item = document.createElement("li");
  item.dataset.tone = tone;
  const time = document.createElement("span");
  time.className = "timeline-time";
  time.textContent = new Date().toLocaleTimeString([], { hour12: false });
  const text = document.createElement("span");
  text.textContent = status;
  item.append(time, text);
  el.pollTimeline.append(item);
  while (el.pollTimeline.children.length > 40) {
    el.pollTimeline.firstElementChild?.remove();
  }
  el.pollTimeline.scrollTop = el.pollTimeline.scrollHeight;
}

function showAuthorizationCode(code) {
  el.authCodeWrap.hidden = false;
  el.authCode.textContent = code;
  el.toExchange.disabled = false;
  el.stopPolling.disabled = true;
  el.retryAuthorize.disabled = false;
  setBadge(el.pollBadge, "success", "Approved");
  el.pollMeta.textContent = "Approved — authorization code received";
}

function continueToExchange() {
  setMaxStep(4);
  setActiveStep(4);
  renderTokenRequest();
  scrollToStep(4);
  el.exchangeBtn.focus({ preventScroll: true });
  log("Ready to exchange the authorization code for tokens.", "info");
}

function renderTokenRequest() {
  const flow = state.flow;
  if (!flow) {
    el.tokenRequest.textContent = "No active flow.";
    el.exchangeBtn.disabled = true;
    return;
  }
  if (!flow.code) {
    el.tokenRequest.textContent =
      "This authorization code was already exchanged or is no longer available. Verify the existing tokens or start a new flow.";
    el.exchangeBtn.disabled = true;
    return;
  }
  if (state.apiMode === "static") {
    const body = new URLSearchParams({
      grant_type: "authorization_code",
      code: flow.code,
      client_id: flow.providerAddress,
      code_verifier: flow.verifier
    });
    el.tokenRequest.textContent = [
      `POST ${state.config.endpoints.token}`,
      "Content-Type: application/x-www-form-urlencoded",
      "",
      body.toString(),
      "",
      "No client secret. The browser calls the live token endpoint directly."
    ].join("\n");
  } else {
    el.tokenRequest.textContent = [
      "POST /api/exchange",
      "Content-Type: application/json",
      "",
      JSON.stringify(
        {
          code: flow.code,
          codeVerifier: flow.verifier,
          providerAddress: flow.providerAddress
        },
        null,
        2
      ),
      "",
      `Server forwards to: POST ${state.config.endpoints.token}`,
      "grant_type=authorization_code",
      "code=<authorization code>",
      `client_id=${flow.providerAddress}`,
      "code_verifier=<PKCE verifier>"
    ].join("\n");
  }
  el.exchangeBtn.disabled = false;
}

async function exchangeTokens() {
  const flow = state.flow;
  if (!flow?.code) {
    setStatus(
      el.exchangeStatus,
      "There is no unused authorization code to exchange.",
      "error"
    );
    return;
  }

  el.exchangeBtn.disabled = true;
  el.verifyBtn.disabled = true;
  setStatus(
    el.exchangeStatus,
    state.apiMode === "static"
      ? "Exchanging the authorization code with Alien SSO…"
      : "Exchanging the authorization code…",
    "info"
  );
  log(
    state.apiMode === "static"
      ? "Calling the Alien SSO token endpoint directly from this browser."
      : "Calling the local backend to exchange the authorization code.",
    "info"
  );

  try {
    const tokens = await state.apiClient.exchange({
      code: flow.code,
      codeVerifier: flow.verifier,
      providerAddress: flow.providerAddress
    });
    if (state.flow !== flow) {
      log("A token response arrived after the flow changed; it was ignored.", "warning");
      return;
    }
    if (!tokens || typeof tokens !== "object") {
      throw new Error("The token endpoint returned an empty response.");
    }

    let idPayload = null;
    if (typeof tokens.id_token === "string") {
      try {
        idPayload = decodeJwt(tokens.id_token).payload;
      } catch {
        idPayload = null;
      }
    }

    flow.tokens = tokens;
    flow.code = null;
    saveFlow();
    renderJson(el.tokenResponse, tokens);
    renderTokenSummary(tokens);
    renderDecodedToken(el.idTokenDecoded, tokens.id_token, "ID token");
    renderDecodedToken(el.accessTokenDecoded, tokens.access_token, "access token");

    state.session = {
      tokens,
      providerAddress: flow.providerAddress,
      nonce: flow.nonce,
      verified: false,
      claims: idPayload,
      obtainedAt: Date.now()
    };
    saveSession();
    renderSession(idPayload, { verified: false, stored: true });

    const hasIdToken = typeof tokens.id_token === "string" && tokens.id_token.length > 0;
    el.verifyBtn.disabled = !hasIdToken;
    el.userinfoBtn.disabled = true;
    setStatus(
      el.exchangeStatus,
      hasIdToken
        ? "Tokens received. Verify the ID token before trusting the session."
        : "Tokens received, but the response did not include an ID token.",
      hasIdToken ? "success" : "warning"
    );
    log(
      hasIdToken
        ? "Token exchange succeeded. ID and access tokens received."
        : "Token exchange succeeded, but no ID token was returned.",
      hasIdToken ? "success" : "warning"
    );
    announce(
      hasIdToken
        ? "Tokens received. Verify the ID token next."
        : "Tokens received without an ID token. Verification is unavailable."
    );
  } catch (error) {
    if (state.flow !== flow) {
      log("A token exchange error arrived after the flow changed; it was ignored.", "warning");
      return;
    }
    const hint =
      error instanceof ApiError && error.code === "invalid_grant"
        ? " The code may have already been used. Generate a new deep link."
        : "";
    el.exchangeBtn.disabled = !flow.code;
    el.verifyBtn.disabled = true;
    setStatus(
      el.exchangeStatus,
      `Token exchange failed: ${describeError(error)}.${hint}`,
      "error"
    );
    log(`Token exchange failed: ${describeError(error)}.`, "error");
  }
}

function renderTokenSummary(tokens) {
  const rows = [
    ["Token type", tokens.token_type ?? "not returned"],
    [
      "Expires in",
      typeof tokens.expires_in === "undefined"
        ? "not returned"
        : `${tokens.expires_in} seconds`
    ],
    [
      "ID token",
      typeof tokens.id_token === "string"
        ? `${tokens.id_token.length} characters`
        : "missing"
    ],
    [
      "Access token",
      typeof tokens.access_token === "string"
        ? `${tokens.access_token.length} characters`
        : "missing"
    ],
    ["Refresh token", tokens.refresh_token ? "returned" : "not returned"],
    ["Scope", tokens.scope ?? "not returned"]
  ];
  const list = document.createElement("dl");
  list.className = "kv token-kv";
  for (const [name, value] of rows) {
    const item = document.createElement("div");
    const term = document.createElement("dt");
    term.textContent = name;
    const description = document.createElement("dd");
    description.textContent = value;
    item.append(term, description);
    list.append(item);
  }
  const note = document.createElement("p");
  note.className = "hint";
  note.textContent =
    "These tokens stay in this tab. In production, keep refresh tokens on the server and never log them.";
  el.tokenSummary.replaceChildren(list, note);
  el.tokenSummary.hidden = false;
}

function renderDecodedToken(element, token, label) {
  if (typeof token !== "string" || !token) {
    element.textContent = `No ${label} was returned.`;
    return;
  }
  try {
    const decoded = decodeJwt(token);
    renderJson(element, { header: decoded.header, payload: decoded.payload });
  } catch (error) {
    element.textContent = `Could not decode the ${label}: ${error.message}`;
  }
}

function getVerificationContext() {
  const tokens = state.flow?.tokens ?? state.session?.tokens;
  const nonce = state.flow?.nonce ?? state.session?.nonce;
  const providerAddress =
    state.flow?.providerAddress ?? state.session?.providerAddress;
  if (!tokens?.id_token) {
    return { error: "No ID token is available. Run the token exchange first." };
  }
  if (!nonce) {
    return {
      error: "The nonce for this flow is not available. Start a new flow."
    };
  }
  if (!providerAddress) {
    return {
      error: "The provider address is not available. Start a new flow."
    };
  }
  return { tokens, nonce, providerAddress };
}

async function verifyIdentity() {
  const context = getVerificationContext();
  if (context.error) {
    setMaxStep(5);
    setActiveStep(5);
    scrollToStep(5);
    setStatus(el.verifyStatus, context.error, "error");
    return;
  }

  setMaxStep(5);
  setActiveStep(5);
  scrollToStep(5);
  el.verifyBtn.disabled = true;
  el.reverifyBtn.disabled = true;
  el.userinfoBtn.disabled = true;
  el.verifyChecks.replaceChildren();
  setStatus(
    el.verifyStatus,
    state.apiMode === "static"
      ? "Verifying the ID token in this browser with WebCrypto…"
      : "Verifying the ID token on the server…",
    "info"
  );
  log(
    state.apiMode === "static"
      ? "Calling the Alien SSO JWKS endpoint and verifying the RS256 signature in this browser."
      : "Calling the local backend to verify the ID token signature and claims.",
    "info"
  );
  const flowAtStart = state.flow;
  const sessionAtStart = state.session;

  try {
    const result = await state.apiClient.verify({
      idToken: context.tokens.id_token,
      providerAddress: context.providerAddress,
      nonce: context.nonce
    });
    if (state.flow !== flowAtStart || state.session !== sessionAtStart) {
      log("A verification result arrived after the flow changed; it was ignored.", "warning");
      return;
    }
    const checks = Array.isArray(result?.checks) ? result.checks : [];
    renderChecks(checks);
    renderJson(el.verifyRaw, result);
    renderJson(el.verifiedJson, {
      header: result?.header ?? null,
      payload: result?.payload ?? null,
      jwk: result?.jwk ?? null,
      jwksKeys: result?.jwksKeys ?? [],
      expectedIssuer: result?.expectedIssuer ?? null,
      expectedAudience: result?.expectedAudience ?? null
    });
    el.verifiedDetails.hidden = false;
    el.verifiedDetails.open = true;

    if (result?.valid === true) {
      const payload = result.payload ?? {};
      state.session = {
        tokens: context.tokens,
        providerAddress: context.providerAddress,
        nonce: context.nonce,
        verified: true,
        claims: payload,
        obtainedAt: state.session?.obtainedAt ?? Date.now(),
        verifiedAt: Date.now()
      };
      saveSession();
      renderSession(payload, { verified: true, stored: false });
      el.userinfoBtn.disabled = !context.tokens.access_token;
      setStatus(
        el.verifyStatus,
        `Verified. The ID token signature and claims are valid. Signed in as ${payload.sub ?? "unknown"}.`,
        "success"
      );
      announce(`Verification passed. Signed in as ${payload.sub ?? "the user"}.`);
      log(
        `ID token verified: ${checks.filter((check) => check.status === "pass").length} checks passed.`,
        "success"
      );
    } else {
      clearSessionState();
      el.userinfoBtn.disabled = true;
      const failed = checks
        .filter((check) => check.status === "fail")
        .map((check) => check.label)
        .join(", ");
      setStatus(
        el.verifyStatus,
        "Verification failed. Do not trust these tokens. Review the failed checks below.",
        "error"
      );
      log(`ID token verification failed: ${failed || "unknown reason"}.`, "error");
    }
  } catch (error) {
    if (state.flow !== flowAtStart || state.session !== sessionAtStart) {
      log("A verification error arrived after the flow changed; it was ignored.", "warning");
      return;
    }
    setStatus(
      el.verifyStatus,
      `Verification request failed: ${describeError(error)}.`,
      "error"
    );
    log(`Verification request failed: ${describeError(error)}.`, "error");
  } finally {
    const remaining = getVerificationContext();
    el.verifyBtn.disabled = Boolean(remaining.error);
    el.reverifyBtn.disabled =
      !state.session?.tokens?.id_token || !state.session?.nonce;
  }
}

function renderChecks(checks) {
  el.verifyChecks.replaceChildren();
  if (checks.length === 0) {
    const item = document.createElement("li");
    item.className = "check";
    item.dataset.status = "warning";
    const label = document.createElement("span");
    label.className = "check-label";
    label.textContent = "No verification checks were returned.";
    item.append(label);
    el.verifyChecks.append(item);
    return;
  }
  for (const check of checks) {
    const item = document.createElement("li");
    item.className = "check";
    item.dataset.status = check.status;
    const dot = document.createElement("span");
    dot.className = "check-dot";
    dot.setAttribute("aria-hidden", "true");
    const body = document.createElement("div");
    body.className = "check-body";
    const label = document.createElement("p");
    label.className = "check-label";
    label.textContent = check.label;
    const detail = document.createElement("p");
    detail.className = "check-detail";
    detail.textContent = check.detail;
    body.append(label, detail);
    const status = document.createElement("span");
    status.className = "check-status";
    status.textContent =
      check.status === "pass" ? "Pass" : check.status === "fail" ? "Fail" : "Info";
    item.append(dot, body, status);
    el.verifyChecks.append(item);
  }
}

async function checkUserInfo() {
  const session = state.session;
  if (!session?.tokens?.access_token) {
    renderUserInfoResult("error", "No access token", "Run the token exchange first.");
    announce("No access token is available for the UserInfo request.", true);
    return;
  }

  el.userinfoBtn.disabled = true;
  try {
    const result = await state.apiClient.userinfo({
      accessToken: session.tokens.access_token,
      providerAddress: session.providerAddress
    });
    if (state.session !== session) {
      log("A UserInfo response arrived after the session changed; it was ignored.", "warning");
      return;
    }
    const idSubject = session.claims?.sub;
    const matches = Boolean(idSubject) && result.sub === idSubject;
    renderUserInfoResult(
      matches ? "success" : "error",
      matches
        ? "UserInfo matches the verified ID token"
        : "UserInfo does not match the verified ID token",
      `ID token sub: ${idSubject ?? "unknown"} · UserInfo sub: ${result.sub ?? "unknown"} · aud: ${formatAudience(result.aud)}`
    );
    if (matches) {
      log("UserInfo sub matches the verified ID token sub.", "success");
      announce("UserInfo returned the same subject as the verified ID token.");
    } else {
      log("UserInfo sub does NOT match the verified ID token sub.", "error");
      announce("Warning. UserInfo subject does not match the ID token.", true);
    }
  } catch (error) {
    if (state.session !== session) {
      log("A UserInfo error arrived after the session changed; it was ignored.", "warning");
      return;
    }
    renderUserInfoResult(
      "error",
      "UserInfo request failed",
      describeError(error)
    );
    log(`UserInfo request failed: ${describeError(error)}.`, "error");
  } finally {
    el.userinfoBtn.disabled = !state.session?.tokens?.access_token;
  }
}

function renderUserInfoResult(tone, titleText, detailText) {
  const card = document.createElement("div");
  card.className = "userinfo-card";
  card.dataset.tone = tone;
  const title = document.createElement("p");
  title.className = "userinfo-title";
  title.textContent = titleText;
  const detail = document.createElement("p");
  detail.className = "hint";
  detail.textContent = detailText;
  card.append(title, detail);
  el.userinfoResult.replaceChildren(card);
  el.userinfoResult.hidden = false;
}

function formatAudience(value) {
  if (Array.isArray(value)) return value.join(", ");
  if (typeof value === "string" && value) return value;
  return "not returned";
}

function renderSession(payload, { verified, stored }) {
  const claims = payload ?? state.session?.claims ?? {};
  el.sessionCard.hidden = false;
  el.sessionSub.textContent =
    typeof claims.sub === "string" && claims.sub ? claims.sub : "Not available";
  el.sessionIssuer.textContent =
    typeof claims.iss === "string"
      ? claims.iss
      : state.config?.issuer ?? "Not available";
  el.sessionExpiry.textContent =
    typeof claims.exp === "number" ? formatTime(claims.exp) : "Not available";
  setBadge(
    el.sessionStatusBadge,
    verified ? "success" : "warning",
    verified ? "Verified" : "Unverified"
  );
  const verifiedBy = state.apiMode === "static" ? "This browser (WebCrypto)" : "The local backend";
  el.sessionNote.textContent = verified
    ? `${verifiedBy} verified the RS256 signature and claims for this session.`
    : stored
      ? "Tokens are stored for this tab only. Verify the ID token before trusting them."
      : "Verification is required before using these tokens.";
  el.reverifyBtn.hidden = false;
  el.reverifyBtn.disabled =
    !state.session?.tokens?.id_token || !state.session?.nonce;
  el.sideLogout.hidden = false;
}

function clearSessionState() {
  state.session = null;
  removeStored("session", STORAGE_KEYS.session);
  el.sessionCard.hidden = true;
  el.sessionNote.textContent = "";
  el.userinfoResult.hidden = true;
  el.userinfoResult.replaceChildren();
  el.userinfoBtn.disabled = true;
  el.reverifyBtn.disabled = true;
  el.sideLogout.hidden = true;
}

function signOut() {
  const hadSession = Boolean(state.session);
  clearSessionState();
  resetFlowUi();
  log(
    hadSession
      ? "Signed out locally. Tokens and flow state were cleared from this tab."
      : "Flow state was cleared from this tab.",
    "info"
  );
  announce(
    hadSession
      ? "Signed out. Tokens and flow state were cleared from this tab."
      : "Flow state cleared."
  );
  scrollToStep(1);
}

function resetFlowUi() {
  clearPollingTimers();
  state.polling.active = false;
  state.polling.count = 0;
  state.polling.failures = 0;
  state.polling.lastStatus = null;
  state.flow = null;
  removeStored("session", STORAGE_KEYS.flow);

  el.pkceStatus.textContent = "No PKCE values yet.";
  el.pkceStatus.dataset.tone = "neutral";
  el.pkceVerifier.textContent = "—";
  el.pkceChallenge.textContent = "—";
  el.pkceState.textContent = "—";
  el.pkceNonce.textContent = "—";
  el.authUrlPreview.textContent = "—";
  renderAuthParamsPlaceholder();

  el.authorizeRequest.textContent = "—";
  el.authorizeResponse.textContent = "—";
  el.pollResponse.textContent = "—";
  el.pollTimeline.replaceChildren();
  el.pollError.hidden = true;
  el.pollError.textContent = "";
  el.deepLink.value = "";
  setDeepLink(null);
  renderQrPlaceholder("Generate a deep link to show a QR code.");
  setBadge(el.pollBadge, "neutral", "Idle");
  el.pollMeta.textContent = "No deep link yet.";
  el.stopPolling.disabled = true;
  el.retryAuthorize.disabled = false;
  el.generateQr.disabled = false;
  el.regeneratePkce.disabled = false;
  el.authCodeWrap.hidden = true;
  el.authCode.textContent = "—";
  el.toExchange.disabled = true;

  el.exchangeStatus.textContent = "Waiting for an authorization code.";
  el.exchangeStatus.dataset.tone = "neutral";
  el.tokenRequest.textContent = "—";
  el.exchangeBtn.disabled = true;
  el.tokenSummary.hidden = true;
  el.tokenSummary.replaceChildren();
  el.tokenResponse.textContent = "—";
  el.idTokenDecoded.textContent = "—";
  el.accessTokenDecoded.textContent = "—";
  el.verifyBtn.disabled = true;

  el.verifyStatus.textContent = "Run the token exchange first.";
  el.verifyStatus.dataset.tone = "neutral";
  el.verifyChecks.replaceChildren();
  el.verifiedDetails.hidden = true;
  el.verifiedDetails.open = false;
  el.verifiedJson.textContent = "—";
  el.verifyRaw.textContent = "—";
  el.userinfoBtn.disabled = true;
  el.userinfoResult.hidden = true;
  el.userinfoResult.replaceChildren();

  setMaxStep(1);
  setActiveStep(1);
}

function renderAuthParamsPlaceholder() {
  el.authParamsBody.replaceChildren();
  const row = document.createElement("tr");
  const cell = document.createElement("td");
  cell.colSpan = 2;
  cell.className = "muted";
  cell.textContent = "Start a flow to see the authorization parameters.";
  row.append(cell);
  el.authParamsBody.append(row);
}

function restoreSession() {
  const saved = readStored("session", STORAGE_KEYS.session);
  if (!saved || typeof saved !== "object" || !saved.tokens?.id_token) return false;
  if (
    typeof saved.providerAddress !== "string" ||
    !saved.providerAddress ||
    typeof saved.nonce !== "string" ||
    !saved.nonce
  ) {
    removeStored("session", STORAGE_KEYS.session);
    return false;
  }

  let payload;
  try {
    payload = decodeJwt(saved.tokens.id_token).payload;
  } catch {
    removeStored("session", STORAGE_KEYS.session);
    return false;
  }
  if (typeof payload.exp === "number" && payload.exp * 1000 <= Date.now()) {
    removeStored("session", STORAGE_KEYS.session);
    log("A stored session had an expired ID token and was cleared.", "info");
    return false;
  }

  state.session = {
    tokens: saved.tokens,
    providerAddress: saved.providerAddress,
    nonce: saved.nonce,
    verified: false,
    claims: payload,
    obtainedAt: typeof saved.obtainedAt === "number" ? saved.obtainedAt : Date.now()
  };
  state.providerAddress = saved.providerAddress;
  el.provider.value = saved.providerAddress;
  updateProviderHint();
  renderSession(payload, { verified: false, stored: true });
  log(
    "Stored tokens were restored from this tab. Verify the ID token before trusting them.",
    "warning"
  );
  announce("Stored session restored. Verify the ID token before trusting it.");
  return true;
}

function restoreFlow() {
  if (state.session) return false;
  const flow = readStored("session", STORAGE_KEYS.flow);
  if (!flow || typeof flow !== "object") return false;

  const required = [
    "providerAddress",
    "verifier",
    "challenge",
    "authState",
    "nonce",
    "authUrl"
  ];
  if (required.some((key) => typeof flow[key] !== "string" || !flow[key])) {
    removeStored("session", STORAGE_KEYS.flow);
    return false;
  }
  if (
    flow.expiresAt &&
    !flow.code &&
    Date.now() >= flow.expiresAt * 1000
  ) {
    removeStored("session", STORAGE_KEYS.flow);
    log("A stored pending flow expired and was discarded.", "info");
    return false;
  }

  state.flow = flow;
  state.providerAddress = flow.providerAddress;
  el.provider.value = flow.providerAddress;
  updateProviderHint();
  renderPkce(flow);
  renderAuthParams(flow);

  if (flow.authorizeResponse && flow.deepLink && flow.pollingCode) {
    setMaxStep(3);
    setActiveStep(3);
    renderAuthorizeState(flow);
    if (flow.code) {
      log(
        "Restored an approved flow from this tab. Continue to the token exchange.",
        "info"
      );
      announce("Approved flow restored. Continue to the token exchange.");
    } else {
      log("Resumed polling from this tab.", "info");
      startPolling();
    }
    return true;
  }

  setMaxStep(2);
  setActiveStep(2);
  log("Restored PKCE values from this tab. Generate a new deep link.", "info");
  return true;
}

function saveFlow() {
  if (!state.flow) {
    removeStored("session", STORAGE_KEYS.flow);
    return;
  }
  const persisted = { ...state.flow };
  delete persisted.tokens;
  delete persisted.pollResponse;
  writeStored("session", STORAGE_KEYS.flow, persisted);
}

function saveSession() {
  if (!state.session) {
    removeStored("session", STORAGE_KEYS.session);
    return;
  }
  writeStored("session", STORAGE_KEYS.session, state.session);
}

function loadProvider() {
  const saved = readStored("local", STORAGE_KEYS.provider);
  if (typeof saved === "string" && saved.trim()) {
    el.provider.value = saved.trim();
    state.providerAddress = saved.trim();
  }
}

function saveProvider(provider) {
  writeStored("local", STORAGE_KEYS.provider, provider);
}

function setMaxStep(step) {
  state.maxStep = Math.max(1, Math.min(5, step));
  renderStepState();
}

function setActiveStep(step) {
  state.activeStep = Math.max(1, Math.min(5, step));
  renderStepState();
}

function setView(view) {
  const next = view === "console" ? "console" : "flow";
  if (el.layout) el.layout.dataset.view = next;
  for (const tab of el.viewTabs) {
    tab.setAttribute("aria-pressed", String(tab.dataset.viewTarget === next));
  }
}

function renderStepState() {
  for (const section of el.steps) {
    const step = Number(section.dataset.stepPanel);
    section.hidden = step > state.maxStep;
    section.classList.toggle("is-active", step === state.activeStep);
  }
  for (const chip of el.stepChips) {
    const step = Number(chip.dataset.stepTarget);
    chip.disabled = step > state.maxStep;
    chip.dataset.state =
      step < state.activeStep
        ? "done"
        : step === state.activeStep
          ? "current"
          : "todo";
    if (step === state.activeStep) {
      chip.setAttribute("aria-current", "step");
    } else {
      chip.removeAttribute("aria-current");
    }
  }
}

function scrollToStep(step) {
  const section = el.steps.find(
    (candidate) => Number(candidate.dataset.stepPanel) === step
  );
  if (!section) return;
  const heading = section.querySelector("h2");
  const behavior = prefersReducedMotion() ? "auto" : "smooth";
  section.scrollIntoView({ behavior, block: "start" });
  heading?.focus({ preventScroll: true });
}

function prefersReducedMotion() {
  return window.matchMedia?.("(prefers-reduced-motion: reduce)").matches ?? false;
}

function showSnippet(name) {
  const snippet = CODE_SNIPPETS[name];
  if (!snippet) return;
  state.snippet = name;
  el.codeBox.textContent = snippet;
  for (const tab of el.codeTabs) {
    tab.setAttribute("aria-pressed", String(tab.dataset.code === name));
  }
}

function ssoEndpoint(path) {
  return new URL(path, state.config.ssoBaseUrl).toString();
}

function toEpochSeconds(value) {
  if (typeof value === "number" && Number.isFinite(value)) {
    return value > 1e12 ? Math.floor(value / 1000) : Math.floor(value);
  }
  if (typeof value === "string" && value.trim()) {
    const numeric = Number(value);
    if (Number.isFinite(numeric)) {
      return numeric > 1e12 ? Math.floor(numeric / 1000) : Math.floor(numeric);
    }
    const parsed = Date.parse(value);
    if (Number.isFinite(parsed)) return Math.floor(parsed / 1000);
  }
  return null;
}

async function readJsonResponse(response) {
  const text = await response.text();
  if (!text) return null;
  try {
    return JSON.parse(text);
  } catch {
    return null;
  }
}

function describeHttpError(response, data) {
  const description =
    typeof data?.error_description === "string"
      ? data.error_description
      : typeof data?.error === "string"
        ? data.error
        : null;
  return description
    ? `${description} (HTTP ${response.status})`
    : `HTTP ${response.status}`;
}

function describeError(error) {
  if (error instanceof ApiError) {
    const detail = error.description || error.code || "Request failed";
    return error.status ? `${detail} (HTTP ${error.status})` : detail;
  }
  return error?.message ? String(error.message) : String(error);
}

function getStorage(kind) {
  try {
    return kind === "local" ? window.localStorage : window.sessionStorage;
  } catch {
    return null;
  }
}

function readStored(kind, key) {
  const storage = getStorage(kind);
  if (!storage) return null;
  try {
    const raw = storage.getItem(key);
    return raw ? JSON.parse(raw) : null;
  } catch {
    return null;
  }
}

function writeStored(kind, key, value) {
  const storage = getStorage(kind);
  if (!storage) return;
  try {
    storage.setItem(key, JSON.stringify(value));
  } catch {
    log("Browser storage is unavailable; progress will not survive a reload.", "warning");
  }
}

function removeStored(kind, key) {
  const storage = getStorage(kind);
  if (!storage) return;
  try {
    storage.removeItem(key);
  } catch {
    log("Could not clear browser storage.", "warning");
  }
}

init().catch((error) => {
  log(`Unexpected startup error: ${error?.message ?? String(error)}`, "error");
  handleConfigFailure(error);
});
