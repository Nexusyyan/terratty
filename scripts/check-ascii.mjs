#!/usr/bin/env node
// Pure 7-bit ASCII source auditor for repository source and config files.

import fs from "node:fs";
import path from "node:path";

const INCLUDE_RE = /\.(?:rs|toml|yml|yaml|sh|ts|tsx|js|jsx|mjs|cjs|py|ps1|go|c|h)$/i;
const SKIP_DIRS = new Set([
  ".git",
  "target",
  "node_modules",
  "dist",
  "dist-release",
  "release-artifacts",
  "release-stage",
  ".venv",
  "__pycache__",
  "build",
  "out",
]);

function parseRootArg(argv) {
  for (let i = 0; i < argv.length; i += 1) {
    if (argv[i] === "--root" && argv[i + 1]) {
      return path.resolve(argv[i + 1]);
    }
  }
  return process.cwd();
}

function walk(dir, out) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      if (!SKIP_DIRS.has(entry.name)) {
        walk(full, out);
      }
    } else if (entry.isFile() && INCLUDE_RE.test(entry.name)) {
      out.push(full);
    }
  }
}

const rootDir = parseRootArg(process.argv.slice(2));
const files = [];
walk(rootDir, files);
files.sort((a, b) => a.localeCompare(b));

const violations = [];
for (const file of files) {
  const buf = fs.readFileSync(file);
  const bad = [];
  let line = 1;
  let col = 1;
  for (let i = 0; i < buf.length; i += 1) {
    const b = buf[i];
    if (b > 127 && bad.length < 5) {
      bad.push(`L${line}:C${col}(0x${b.toString(16).toUpperCase().padStart(2, "0")})`);
    }
    if (b === 10) {
      line += 1;
      col = 1;
    } else {
      col += 1;
    }
  }
  if (bad.length > 0) {
    const rel = path.relative(rootDir, file).split(path.sep).join("/");
    violations.push(`${rel}: ${bad.join(", ")}`);
  }
}

if (violations.length > 0) {
  console.error(`FAIL: non-ASCII bytes found in ${violations.length} file(s):`);
  for (const v of violations) {
    console.error(`  - ${v}`);
  }
  process.exit(1);
}

console.log(`OK: checked ${files.length} file(s) under '${rootDir}', all pure 7-bit ASCII.`);
