#!/usr/bin/env node
/**
 * TerraTTY Plan B Manifest Merger & Ed25519 Re-Signer.
 *
 * Merges macos-aarch64 (TerraTTY-macos-arm64.zip) into the Draft Release
 * latest.json and re-signs latest.json in-memory using Node.js native Ed25519
 * (TERRATTY_UPDATER_PRIVATE_KEY from environment), verifying the derived
 * public key against the embedded updater public key before writing latest.json.sig.
 */

import { execFileSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

const EXPECTED_PUBLIC_KEY_B64 = "bW5CncQHtWhSfYzsIfUW58E1QqkEf4BRpipy97dzh10=";

function parseArgs(argv) {
  const opts = { tag: "", draftDir: "", macDir: "", outDir: "" };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--tag" && argv[i + 1]) opts.tag = argv[++i];
    else if (arg === "--draft-dir" && argv[i + 1]) opts.draftDir = path.resolve(argv[++i]);
    else if (arg === "--mac-dir" && argv[i + 1]) opts.macDir = path.resolve(argv[++i]);
    else if (arg === "--out-dir" && argv[i + 1]) opts.outDir = path.resolve(argv[++i]);
    else throw new Error(`Unknown argument: ${arg}`);
  }
  if (!opts.tag || !opts.draftDir || !opts.macDir || !opts.outDir) {
    throw new Error(
      "Usage: node scripts/merge-release-manifest.mjs --tag TAG --draft-dir DIR --mac-dir DIR --out-dir DIR",
    );
  }
  return opts;
}

function resolveGithubRepo() {
  try {
    const url = execFileSync("git", ["remote", "get-url", "origin"], { encoding: "utf8" }).trim();
    const m = url.match(/github\.com[:/]([^/]+\/[^/.]+?)(?:\.git)?$/);
    if (m) return m[1];
  } catch {
    // Fallback below
  }
  return "Nexusyyan/terratty";
}

function main() {
  const opts = parseArgs(process.argv.slice(2));
  const rawPem = process.env.TERRATTY_UPDATER_PRIVATE_KEY || "";
  if (!rawPem.trim()) {
    throw new Error(
      "TERRATTY_UPDATER_PRIVATE_KEY is required to Ed25519-sign TerraTTY latest.json. " +
        "Provide it via your secret manager or environment before running.",
    );
  }

  const draftLatestPath = path.join(opts.draftDir, "latest.json");
  const macZipName = "TerraTTY-macos-arm64.zip";
  const macZipPath = path.join(opts.macDir, macZipName);

  if (!fs.existsSync(draftLatestPath)) {
    throw new Error(`Missing Draft latest.json at ${draftLatestPath}`);
  }
  if (!fs.existsSync(macZipPath)) {
    throw new Error(`Missing macOS artifact at ${macZipPath}`);
  }

  const manifest = JSON.parse(fs.readFileSync(draftLatestPath, "utf8"));
  const repo = resolveGithubRepo();
  const macBytes = fs.readFileSync(macZipPath);
  const macDigest = crypto.createHash("sha256").update(macBytes).digest("hex");

  const nextPlatforms = {
    "macos-aarch64": {
      url: `https://github.com/${repo}/releases/download/${opts.tag}/${macZipName}`,
      sha256: macDigest,
      size: macBytes.length,
      kind: "mac_os_app_zip",
    },
    ...(manifest.platforms || {}),
  };
  manifest.platforms = nextPlatforms;

  const payloadText = `${JSON.stringify(manifest, null, 2)}\n`;
  const payloadBytes = Buffer.from(payloadText, "utf8");

  // Normalize literal "\n" escapes if stored single-line in a secret manager
  const normalizedPem = rawPem.includes("\\n") ? rawPem.replace(/\\n/g, "\n") : rawPem;
  const privateKey = crypto.createPrivateKey(normalizedPem);
  const publicKey = crypto.createPublicKey(privateKey);
  const spkiDer = publicKey.export({ type: "spki", format: "der" });
  const rawPub32 = spkiDer.subarray(spkiDer.length - 32);
  const derivedPubB64 = rawPub32.toString("base64");

  if (derivedPubB64 !== EXPECTED_PUBLIC_KEY_B64) {
    throw new Error(
      "Signing key public key mismatch against embedded TerraTTY updater public key.",
    );
  }

  const signature = crypto.sign(null, payloadBytes, privateKey);
  const ok = crypto.verify(null, payloadBytes, publicKey, signature);
  if (!ok) {
    throw new Error("Self-verification of Ed25519 signature failed.");
  }

  const outLatestPath = path.join(opts.outDir, "latest.json");
  const outSigPath = path.join(opts.outDir, "latest.json.sig");
  fs.writeFileSync(outLatestPath, payloadBytes);
  fs.writeFileSync(outSigPath, signature.toString("base64"), "utf8");

  console.log(`[merge-release-manifest] Merged macos-aarch64 and verified Ed25519 signature (${outSigPath})`);
}

main();
