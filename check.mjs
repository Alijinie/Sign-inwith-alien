import { spawnSync } from "node:child_process";
import { existsSync, readFileSync, readdirSync } from "node:fs";
import { join, relative } from "node:path";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("..", import.meta.url));
const failures = [];
let checks = 0;

function ok() {
  checks += 1;
}

function fail(message) {
  failures.push(message);
}

function read(path) {
  return readFileSync(join(root, path), "utf8");
}

function localAssetPath(value) {
  if (/^[a-z][a-z0-9+.-]*:/i.test(value) || value.startsWith("//")) return null;
  return join("public", value.replace(/^\/+/, ""));
}

function walk(directory, extensions, output) {
  for (const entry of readdirSync(join(root, directory), { withFileTypes: true })) {
    if (entry.name === "node_modules" || entry.name.startsWith(".")) continue;
    const path = join(directory, entry.name);
    if (entry.isDirectory()) {
      walk(path, extensions, output);
    } else if (extensions.some((extension) => entry.name.endsWith(extension))) {
      output.push(path);
    }
  }
  return output;
}

const requiredFiles = [
  "public/index.html",
  "public/styles.css",
  "public/js/app.js",
  "public/js/api.js",
  "public/js/jwt.js",
  "public/js/pkce.js",
  "public/js/snippets.js",
  "public/js/static-api.js",
  "public/js/static-config.js",
  "public/js/ui.js",
  "public/js/verify-client.js",
  "public/vendor/qrcode.min.js",
  "server.mjs"
];

for (const file of requiredFiles) {
  if (existsSync(join(root, file))) ok();
  else fail(`Required file is missing: ${file}`);
}

const sourceFiles = walk("server", [".mjs", ".js"], [
  "server.mjs"
]);
walk("public/js", [".js"], sourceFiles);
walk("tests", [".mjs"], sourceFiles);
walk("scripts", [".mjs"], sourceFiles);

for (const file of sourceFiles) {
  const result = spawnSync(process.execPath, ["--check", file], {
    cwd: root,
    encoding: "utf8"
  });
  if (result.status === 0) {
    ok();
  } else {
    fail(`Syntax error in ${file}:\n${(result.stderr || result.stdout).trim()}`);
  }
}

const html = read("public/index.html");
const css = read("public/styles.css");
const app = read("public/js/app.js");
const clientSources = [
  "public/js/app.js",
  "public/js/api.js",
  "public/js/jwt.js",
  "public/js/pkce.js",
  "public/js/snippets.js",
  "public/js/static-api.js",
  "public/js/static-config.js",
  "public/js/ui.js",
  "public/js/verify-client.js"
];

const htmlIds = new Set(
  [...html.matchAll(/\bid\s*=\s*"([^"]+)"/g)].map((match) => match[1])
);

const appIdsBlock = app.match(/const ids = \[([\s\S]*?)\];/);
if (appIdsBlock) {
  const appIds = [...appIdsBlock[1].matchAll(/"([^"]+)"/g)].map((match) => match[1]);
  if (appIds.length === 0) fail("Could not find cached element IDs in public/js/app.js");
  for (const id of appIds) {
    if (htmlIds.has(id)) ok();
    else fail(`public/js/app.js caches #${id}, but public/index.html has no element with that id`);
  }
} else {
  fail("Could not locate the cached element ID list in public/js/app.js");
}

for (const file of clientSources) {
  const source = read(file);
  for (const match of source.matchAll(/getElementById\("([^"]+)"\)/g)) {
    if (htmlIds.has(match[1])) ok();
    else fail(`${file} calls getElementById("${match[1]}"), but no element has that id`);
  }
}

for (const match of html.matchAll(/\bcommandfor\s*=\s*"([^"]+)"/g)) {
  if (htmlIds.has(match[1])) ok();
  else fail(`Copy button points at #${match[1]}, but no element has that id`);
}

for (const match of html.matchAll(/\baria-describedby\s*=\s*"([^"]+)"/g)) {
  for (const id of match[1].split(/\s+/)) {
    if (htmlIds.has(id)) ok();
    else fail(`aria-describedby points at #${id}, but no element has that id`);
  }
}

for (const match of html.matchAll(/\bfor\s*=\s*"([^"]+)"/g)) {
  if (htmlIds.has(match[1])) ok();
  else fail(`Label points at #${match[1]}, but no element has that id`);
}

if (html.includes("Create Provider")) ok();
else fail('public/index.html must contain the text "Create Provider"');

if (/<html[^>]*\blang="[^"]+"/.test(html)) ok();
else fail("public/index.html is missing a lang attribute on <html>");

const inlineScript = /<script(?![^>]*\bsrc\s*=)[^>]*>/i.exec(html);
if (inlineScript) fail(`Inline <script> found, which violates the CSP: ${inlineScript[0]}`);
else ok();

const inlineHandler = /\son[a-z]+\s*=/i.exec(html);
if (inlineHandler) fail(`Inline event handler found, which violates the CSP: ${inlineHandler[0]}`);
else ok();

if (/javascript:/i.test(html)) fail("javascript: URL found in public/index.html");
else ok();

for (const match of html.matchAll(/<script\b[^>]*\bsrc="([^"]+)"/g)) {
  const path = localAssetPath(match[1]);
  if (!path) continue;
  if (existsSync(join(root, path))) ok();
  else fail(`Script file is missing: ${path}`);
}

for (const match of html.matchAll(/<link\b[^>]*\bhref="([^"]+)"[^>]*>/g)) {
  if (!/\brel="stylesheet"/.test(match[0])) continue;
  const path = localAssetPath(match[1]);
  if (!path) continue;
  if (existsSync(join(root, path))) ok();
  else fail(`Stylesheet is missing: ${path}`);
}

if (/(?:src|href)="\/(?!\/)/.test(html)) {
  fail("Internal asset paths must be relative so GitHub Pages project sites work");
} else {
  ok();
}

if (
  html.includes('http-equiv="Content-Security-Policy"') &&
  html.includes("connect-src 'self' https://sso.alien-api.com")
) {
  ok();
} else {
  fail("public/index.html is missing the static deployment CSP meta tag");
}

for (const match of html.matchAll(/<a\b[^>]*\btarget="_blank"[^>]*>/g)) {
  if (/\brel="[^"]*noopener[^"]*"/.test(match[0])) ok();
  else fail(`target="_blank" link is missing rel="noopener": ${match[0]}`);
}

for (const file of clientSources) {
  const source = read(file);
  if (/\.innerHTML\s*=/.test(source)) fail(`${file} assigns to innerHTML`);
  else ok();
  if (/\beval\s*\(|\bnew\s+Function\s*\(/.test(source)) fail(`${file} uses eval or new Function`);
  else ok();
}

if (/@import\b/i.test(css)) fail("public/styles.css uses @import, which violates the CSP");
else ok();

for (const needle of [
  "prefers-reduced-motion: reduce",
  ":focus-visible",
  "light-dark(",
  "[hidden]"
]) {
  if (css.includes(needle)) ok();
  else fail(`public/styles.css is missing required pattern: ${needle}`);
}

const serverApp = read("server/app.mjs");
for (const directive of [
  "default-src 'self'",
  "script-src 'self'",
  "frame-ancestors 'none'",
  "object-src 'none'",
  "base-uri 'none'"
]) {
  if (serverApp.includes(directive)) ok();
  else fail(`server/app.mjs CSP is missing: ${directive}`);
}

if (/script-src[^;]*'unsafe-eval'/.test(serverApp)) fail("CSP allows 'unsafe-eval'");
else ok();

const pagesWorkflow = read(".github/workflows/static.yml");
if (/path:\s*['"]?\.\/public['"]?/.test(pagesWorkflow)) ok();
else fail("GitHub Pages workflow must deploy the public directory");

if (failures.length > 0) {
  console.error(`check failed (${failures.length} problem${failures.length === 1 ? "" : "s"}):`);
  for (const failure of failures) console.error(`- ${failure}`);
  process.exit(1);
}

console.log(
  `check passed: ${checks} checks across ${sourceFiles.length} source files, HTML, CSS, and CSP.`
);
