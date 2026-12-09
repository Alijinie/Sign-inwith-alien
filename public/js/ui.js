export const $ = (selector, root = document) => root.querySelector(selector);
export const $$ = (selector, root = document) => Array.from(root.querySelectorAll(selector));

const MAX_LOG_LINES = 200;
const copyTimers = new WeakMap();
let lastAnnouncement = "";

export function log(message, tone = "info") {
  const container = document.getElementById("log");
  if (!container) return;
  const line = document.createElement("div");
  line.className = "log-line";
  line.dataset.tone = tone;
  const time = document.createElement("time");
  time.dateTime = new Date().toISOString();
  time.textContent = new Date().toLocaleTimeString([], { hour12: false });
  const text = document.createElement("span");
  text.textContent = message;
  line.append(time, text);
  container.append(line);
  while (container.children.length > MAX_LOG_LINES) {
    container.firstElementChild?.remove();
  }
  container.scrollTop = container.scrollHeight;
}

export function announce(message, urgent = false) {
  const region = document.getElementById(urgent ? "alertRegion" : "statusRegion");
  if (!region || !message) return;
  let text = message;
  if (text === lastAnnouncement) text += "\u00A0";
  lastAnnouncement = message;
  region.textContent = "";
  requestAnimationFrame(() => {
    region.textContent = text;
  });
}

export function setBadge(element, tone, text) {
  if (!element) return;
  element.dataset.tone = tone;
  element.textContent = text;
}

export function setStatus(element, message, tone = "info") {
  if (!element) return;
  element.textContent = message;
  element.dataset.tone = tone;
  if (tone === "error") announce(message, true);
}

export function renderJson(element, value) {
  if (!element) return;
  element.textContent = typeof value === "string" ? value : JSON.stringify(value, null, 2);
}

export function formatTime(seconds) {
  if (typeof seconds !== "number" || !Number.isFinite(seconds)) return "unknown";
  return new Date(seconds * 1000).toLocaleString();
}

export function initCopyButtons() {
  if ("CommandEvent" in window) {
    document.addEventListener(
      "command",
      (event) => {
        if (!event.command?.startsWith("--copy")) return;
        if (!(event.target instanceof Element)) return;
        const button =
          event.source instanceof Element &&
          event.source.matches('button[command^="--copy"]')
            ? event.source
            : null;
        if (!button) return;
        void copy(button, event.target);
      },
      true
    );
    return;
  }

  document.addEventListener("click", (event) => {
    if (event.defaultPrevented) return;
    if (!(event.target instanceof Element)) return;
    const button = event.target.closest('button[command^="--copy"]');
    if (!button) return;
    const target = document.getElementById(button.getAttribute("commandfor"));
    if (target) void copy(button, target);
  });
}

async function copy(button, target) {
  const text = target.matches("input, textarea")
    ? target.value
    : (target.innerText ?? target.textContent).trim();
  if (!text) return;

  try {
    if (navigator.clipboard?.writeText) {
      try {
        await navigator.clipboard.writeText(text);
      } catch {
        if (!legacyCopy(text)) throw new Error("Copy failed");
      }
    } else if (!legacyCopy(text)) {
      throw new Error("Copy failed");
    }
    report(button, true);
    announce("Copied to clipboard");
  } catch {
    report(button, false);
    announce("Copy failed", true);
  }
}

function legacyCopy(text) {
  const previousFocus = document.activeElement;
  const field = document.createElement("textarea");
  field.value = text;
  field.setAttribute("readonly", "");
  field.style.cssText = "position:fixed;inset-block-start:0;opacity:0";
  document.body.append(field);
  field.select();
  try {
    return document.execCommand("copy");
  } finally {
    field.remove();
    previousFocus?.focus?.({ preventScroll: true });
  }
}

function report(button, ok) {
  clearTimeout(copyTimers.get(button));
  button.removeAttribute("data-copied");
  button.removeAttribute("data-failed");
  const original = button.dataset.copyLabel ?? button.textContent;
  button.dataset.copyLabel = original;
  button.textContent = ok ? "Copied" : "Copy failed";
  button.setAttribute(ok ? "data-copied" : "data-failed", "");
  copyTimers.set(
    button,
    setTimeout(() => {
      button.removeAttribute("data-copied");
      button.removeAttribute("data-failed");
      button.textContent = button.dataset.copyLabel ?? "Copy";
    }, 2000)
  );
}
