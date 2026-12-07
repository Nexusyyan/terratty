#!/usr/bin/env node
// Generic repository privacy and secret hygiene checker (pure 7-bit ASCII).
// Uses only generic pattern heuristics with zero hardcoded personal identifiers.

import fs from "node:fs";
import path from "node:path";

const SKIP_DIRS = new Set([
  ".git",
  "node_modules",
  "target",
  "dist",
  "dist-release",
  "release-artifacts",
  "release-stage",
  ".venv",
  "__pycache__",
  ".next",
  ".turbo",
  "build",
  "out",
]);

const SKIP_FILES = new Set([
  "Cargo.lock",
  "pnpm-lock.yaml",
  "package-lock.json",
  "yarn.lock",
]);

const BINARY_EXTS = new Set([
  ".png",
  ".jpg",
  ".jpeg",
  ".gif",
  ".webp",
  ".ico",
  ".icns",
  ".bmp",
  ".tiff",
  ".pdf",
  ".zip",
  ".tar",
  ".gz",
  ".bz2",
  ".xz",
  ".7z",
  ".dmg",
  ".exe",
  ".msi",
  ".dll",
  ".so",
  ".dylib",
  ".wasm",
  ".ttf",
  ".otf",
  ".woff",
  ".woff2",
  ".mp3",
  ".mp4",
  ".mov",
  ".sqlite",
  ".db",
  ".bin",
]);

const ALLOWED_HOME_USERS = new Set([
  "demo",
  "dev",
  "test",
  "alice",
  "bob",
  "user",
  "example",
  "developer",
  "tester",
  "username",
  "me",
  "shared",
  "public",
  "default",
  "guest",
  "admin",
  "you",
  "yourname",
  "runner",
  "target",
]);

const PEM_KEY_RE = /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/g;
const TOKEN_PREFIX_RE =
  /\b(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|gho_[A-Za-z0-9]{20,}|ghs_[A-Za-z0-9]{20,}|sk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}|AIza[0-9A-Za-z_-]{35}|AKIA[0-9A-Z]{16}|xox[baprs]-[0-9A-Za-z-]{10,})\b/g;
const MAC_USER_PATH_RE = /(?<![A-Za-z0-9_.-])\/Users\/([A-Za-z0-9._-]+)/g;
const WIN_USER_PATH_RE = /\b[A-Za-z]:\\{1,2}Users\\{1,2}([A-Za-z0-9._-]+)/g;
const PERSONAL_EMAIL_RE = /\b[A-Za-z0-9._%+-]+@(?:gmail|qq|163|icloud)\.com\b/gi;
const CGNAT_IP_RE =
  /\b(100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.(?:25[0-5]|2[0-4]\d|1?\d?\d)\.(?:25[0-5]|2[0-4]\d|1?\d?\d))(\/\d{1,2})?\b/g;

function parseRootArg(argv) {
  for (let i = 0; i < argv.length; i += 1) {
    if (argv[i] === "--root" && argv[i + 1]) {
      return path.resolve(argv[i + 1]);
    }
  }
  return process.cwd();
}

function walk(dir, rootDir, out) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const fullPath = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      if (!SKIP_DIRS.has(entry.name)) {
        walk(fullPath, rootDir, out);
      }
      continue;
    }
    if (!entry.isFile()) continue;
    if (SKIP_FILES.has(entry.name)) continue;
    const ext = path.extname(entry.name).toLowerCase();
    if (BINARY_EXTS.has(ext)) continue;
    const relPath = path.relative(rootDir, fullPath).split(path.sep).join("/");
    if (relPath === "scripts/check-privacy.mjs") continue;
    out.push({ fullPath, relPath });
  }
}

function scanLine(relPath, lineNo, line, findings) {
  if (/privacy-ok/i.test(line)) return;

  for (const match of line.matchAll(PEM_KEY_RE)) {
    findings.push(`${relPath}:${lineNo}: PEM private key header (${match[0]})`);
  }

  for (const match of line.matchAll(TOKEN_PREFIX_RE)) {
    const preview = `${match[0].slice(0, 10)}...`;
    findings.push(`${relPath}:${lineNo}: suspected secret token (${preview})`);
  }

  for (const match of line.matchAll(MAC_USER_PATH_RE)) {
    const user = match[1];
    if (!ALLOWED_HOME_USERS.has(user.toLowerCase())) {
      findings.push(`${relPath}:${lineNo}: non-placeholder macOS home path (/Users/${user})`);
    }
  }

  for (const match of line.matchAll(WIN_USER_PATH_RE)) {
    const user = match[1];
    if (!ALLOWED_HOME_USERS.has(user.toLowerCase())) {
      findings.push(`${relPath}:${lineNo}: non-placeholder Windows home path (${match[0]})`);
    }
  }

  for (const match of line.matchAll(PERSONAL_EMAIL_RE)) {
    findings.push(`${relPath}:${lineNo}: personal email domain (${match[0]})`);
  }

  for (const match of line.matchAll(CGNAT_IP_RE)) {
    const ip = match[1];
    const cidr = match[2] ?? "";
    if (ip === "100.64.0.0" && cidr === "/10") {
      continue;
    }
    findings.push(`${relPath}:${lineNo}: concrete CGNAT IP (${ip}${cidr})`);
  }
}

const rootDir = parseRootArg(process.argv.slice(2));
const files = [];
walk(rootDir, rootDir, files);
files.sort((a, b) => a.relPath.localeCompare(b.relPath));

const findings = [];
let checkedCount = 0;

for (const { fullPath, relPath } of files) {
  const buf = fs.readFileSync(fullPath);
  if (buf.includes(0)) continue;
  checkedCount += 1;
  const lines = buf.toString("utf8").split(/\r?\n/);
  for (let i = 0; i < lines.length; i += 1) {
    scanLine(relPath, i + 1, lines[i], findings);
  }
}

if (findings.length > 0) {
  console.error(`FAIL: privacy check found ${findings.length} violation(s):`);
  for (const item of findings) {
    console.error(`  - ${item}`);
  }
  process.exit(1);
}

console.log(`OK: checked ${checkedCount} file(s), no privacy heuristic violations found.`);
