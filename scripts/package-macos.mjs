#!/usr/bin/env node
/**
 * TerraTTY macOS arm64 Release Packager (Plan B local Apple Silicon builder).
 *
 * Wraps scripts/build-macos-app.sh, re-signs dist/TerraTTY.app via
 * scripts/sign_macos_local.sh (fixed local P12 or ad-hoc fallback), and emits:
 *   - TerraTTY-macos-arm64.zip
 *   - macos-release-manifest.json
 *   - SHA256SUMS.txt
 */

import { execFileSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT = path.resolve(__dirname, "..");

function parseArgs(argv) {
  const opts = {
    skipBuild: false,
    outDir: path.join(ROOT, "dist-release"),
    identity: process.env.TERRATTY_CODESIGN_IDENTITY || "",
    version: "",
  };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "-h" || arg === "--help") {
      console.log(
        "Usage: node scripts/package-macos.mjs [--out-dir DIR] [--version X.Y.Z] [--skip-build] [--identity ID]",
      );
      process.exit(0);
    } else if (arg === "--skip-build") {
      opts.skipBuild = true;
    } else if (arg === "--out-dir" && argv[i + 1]) {
      opts.outDir = path.resolve(ROOT, argv[++i]);
    } else if (arg === "--identity" && argv[i + 1]) {
      opts.identity = argv[++i];
    } else if (arg === "--version" && argv[i + 1]) {
      opts.version = argv[++i].replace(/^v/, "");
    } else {
      throw new Error(`Unknown argument: ${arg}`);
    }
  }
  return opts;
}

function run(cmd, args, options = {}) {
  console.log(`[package-macos] $ ${cmd} ${args.join(" ")}`);
  execFileSync(cmd, args, { cwd: ROOT, stdio: "inherit", ...options });
}

function sha256File(filePath) {
  return crypto.createHash("sha256").update(fs.readFileSync(filePath)).digest("hex");
}

function main() {
  if (process.platform !== "darwin") {
    throw new Error("scripts/package-macos.mjs must run on macOS.");
  }

  const opts = parseArgs(process.argv.slice(2));
  if (!opts.skipBuild) {
    run("bash", [path.join(ROOT, "scripts", "build-macos-app.sh")]);
  }

  const appBundle = path.join(ROOT, "dist", "TerraTTY.app");
  if (!fs.existsSync(appBundle)) {
    throw new Error(`Expected app bundle missing at ${appBundle}`);
  }

  const localSignScript = path.join(ROOT, "scripts", "sign_macos_local.sh");
  if (!opts.identity && fs.existsSync(localSignScript)) {
    run("bash", [localSignScript, appBundle]);
  } else {
    const id = opts.identity || "-";
    run("codesign", ["--force", "--deep", "--sign", id, appBundle]);
    run("codesign", ["--verify", "--deep", "--strict", "--verbose=2", appBundle]);
  }

  fs.mkdirSync(opts.outDir, { recursive: true });
  const zipName = "TerraTTY-macos-arm64.zip";
  const zipPath = path.join(opts.outDir, zipName);
  fs.rmSync(zipPath, { force: true });

  run("ditto", ["-c", "-k", "--sequesterRsrc", "--keepParent", appBundle, zipPath]);

  const digest = sha256File(zipPath);
  fs.writeFileSync(
    path.join(opts.outDir, "macos-release-manifest.json"),
    `${JSON.stringify({ files: [zipName], checksum_files: [zipName] }, null, 2)}\n`,
    "utf8",
  );
  fs.writeFileSync(path.join(opts.outDir, "SHA256SUMS.txt"), `${digest}  ${zipName}\n`, "utf8");

  const stat = fs.statSync(zipPath);
  console.log(`[package-macos] Artifact: ${zipName} (${(stat.size / (1024 * 1024)).toFixed(2)} MB)`);
}

main();
