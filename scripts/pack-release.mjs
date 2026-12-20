#!/usr/bin/env node
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import zlib from "node:zlib";

const REPO = "jasonmao-msj/token-matrix-orca-wallet";
const SIGNING_KEY_ID = "k1";
const PINNED_PUBLIC_KEY_SPKI_B64 = "MCowBQYDK2VwAyEAkgl5uGxWKR3KW0BrOj9KIu2Vh0GL1HxrZIYkai1W2UY=";

const STRICT_STABLE_SEMVER_RE = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/;
const BUNDLE_FILE_PATH_RE =
  /^(?:orca-plugin\.json|tsconfig\.json|(?:src|assets)\/[A-Za-z0-9._-]+(?:\/[A-Za-z0-9._-]+){0,2}\.(?:ts|d\.ts|js|mjs|html|css|json|png|svg|webp))$/;

const MAX_BUNDLE_FILES = 32;
const MAX_SINGLE_FILE_BYTES = 512 * 1024;
const MAX_TOTAL_DECODED_BYTES = 1024 * 1024;
const MAX_UNCOMPRESSED_JSON_BYTES = 2 * 1024 * 1024;
const MAX_COMPRESSED_BUNDLE_BYTES = 512 * 1024;

const ALLOWED_CAPABILITIES = new Set([
  "storage:own",
  "settings:own",
  "secrets:own",
  "notifications:show",
]);

const FORBIDDEN_CONTRIBUTES_KEYS = [
  "hooks",
  "mcpServers",
  "customEditors",
  "newFiles",
  "vmRecipes",
];

const FORBIDDEN_PATH_SEGMENTS = new Set(["__proto__", "constructor", "prototype"]);

const WINDOWS_RESERVED_NAMES = new Set([
  "CON",
  "PRN",
  "AUX",
  "NUL",
  "COM1",
  "COM2",
  "COM3",
  "COM4",
  "COM5",
  "COM6",
  "COM7",
  "COM8",
  "COM9",
  "LPT1",
  "LPT2",
  "LPT3",
  "LPT4",
  "LPT5",
  "LPT6",
  "LPT7",
  "LPT8",
  "LPT9",
]);

const PNG_MAGIC = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);

function parseArgs(argv) {
  const opts = {
    version: "",
    outDir: "dist",
    summary: process.env.RELEASE_SUMMARY || "",
    requiresReconsent: process.env.REQUIRES_RECONSENT === "true",
    publishedAt: process.env.RELEASE_PUBLISHED_AT || new Date().toISOString(),
  };

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--version" && argv[i + 1]) {
      opts.version = argv[++i].replace(/^v/, "").trim();
    } else if (arg === "--out-dir" && argv[i + 1]) {
      opts.outDir = argv[++i].trim();
    } else if (arg === "--summary" && argv[i + 1]) {
      opts.summary = argv[++i].trim();
    } else if (arg === "--requires-reconsent") {
      opts.requiresReconsent = true;
    } else if (arg === "--published-at" && argv[i + 1]) {
      opts.publishedAt = argv[++i].trim();
    } else {
      throw new Error(`Unknown or incomplete argument: ${arg}`);
    }
  }
  return opts;
}

function sha256Hex(buf) {
  return crypto.createHash("sha256").update(buf).digest("hex");
}

function hasNonEmptyValue(val) {
  if (val === undefined || val === null) return false;
  if (Array.isArray(val)) return val.length > 0;
  if (typeof val === "object") return Object.keys(val).length > 0;
  return Boolean(val);
}

function assertSafeRelativePath(relPath) {
  if (relPath.includes("\\") || relPath.startsWith("/") || relPath.includes("..")) {
    throw new Error(`Disallowed path traversal/separator: ${relPath}`);
  }
  if (!BUNDLE_FILE_PATH_RE.test(relPath)) {
    throw new Error(`Path does not match structural allowlist: ${relPath}`);
  }
  for (const seg of relPath.split("/")) {
    if (!seg || seg.startsWith(".")) {
      throw new Error(`Disallowed dot-segment in path: ${relPath}`);
    }
    const rawBase = seg.split(".")[0];
    if (FORBIDDEN_PATH_SEGMENTS.has(seg) || FORBIDDEN_PATH_SEGMENTS.has(rawBase)) {
      throw new Error(`Forbidden prototype segment in path: ${relPath}`);
    }
    if (WINDOWS_RESERVED_NAMES.has(rawBase.toUpperCase())) {
      throw new Error(`Windows reserved device name in path: ${relPath}`);
    }
  }
}

function walkDir(rootDir, subDir, results) {
  const absDir = path.join(rootDir, subDir);
  if (!fs.existsSync(absDir)) return;
  const entries = fs.readdirSync(absDir, { withFileTypes: true });
  for (const entry of entries) {
    if (entry.name.startsWith(".")) continue;
    const rel = `${subDir}/${entry.name}`;
    const abs = path.join(rootDir, rel);
    if (entry.isSymbolicLink()) {
      throw new Error(`Refusing to pack symlink: ${rel}`);
    }
    if (entry.isDirectory()) {
      walkDir(rootDir, rel, results);
    } else if (entry.isFile()) {
      if (subDir.startsWith("src") && /\.(?:test|spec)\.[cm]?[jt]s$/i.test(entry.name)) {
        continue;
      }
      results.push(rel);
    }
  }
}

function main() {
  const rootDir = process.cwd();
  const opts = parseArgs(process.argv.slice(2));

  // 1. Validate orca-plugin.json (no UTF-8 BOM)
  const manifestPath = path.join(rootDir, "orca-plugin.json");
  const manifestRawBytes = fs.readFileSync(manifestPath);
  if (
    manifestRawBytes.length >= 3 &&
    manifestRawBytes[0] === 0xef &&
    manifestRawBytes[1] === 0xbb &&
    manifestRawBytes[2] === 0xbf
  ) {
    throw new Error("orca-plugin.json must not contain a UTF-8 BOM");
  }
  const manifest = JSON.parse(manifestRawBytes.toString("utf8"));
  const manifestVersion = String(manifest.version || "").trim();
  if (!STRICT_STABLE_SEMVER_RE.test(manifestVersion)) {
    throw new Error(`orca-plugin.json version must be strict stable SemVer, got: ${manifestVersion}`);
  }

  // 3-way version lockstep: CLI/tag vs orca-plugin.json vs src/worker.ts
  const envTag = (process.env.GITHUB_REF_NAME || "").trim();
  const requestedVersion =
    opts.version || (envTag.startsWith("v") ? envTag.slice(1) : "");
  if (requestedVersion) {
    if (!STRICT_STABLE_SEMVER_RE.test(requestedVersion)) {
      throw new Error(`Requested version/tag must be strict stable SemVer, got: ${requestedVersion}`);
    }
    if (requestedVersion !== manifestVersion) {
      throw new Error(
        `Version mismatch: requested=${requestedVersion}, orca-plugin.json=${manifestVersion}`,
      );
    }
  }
  const version = manifestVersion;

  const workerSrc = fs.readFileSync(path.join(rootDir, "src", "worker.ts"), "utf8");
  const expectedWorkerConst = `const PLUGIN_VERSION = "${version}";`;
  if (!workerSrc.includes(expectedWorkerConst)) {
    throw new Error(`src/worker.ts must contain ${expectedWorkerConst}`);
  }

  // 2. Semantic manifest checks
  if (manifest.manifestVersion !== 2) {
    throw new Error(`Expected manifestVersion 2, got ${manifest.manifestVersion}`);
  }
  if (manifest.id !== "wallet") {
    throw new Error(`Expected plugin id "wallet", got ${manifest.id}`);
  }
  if (manifest.execution !== "trusted-worker") {
    throw new Error(`Expected execution "trusted-worker", got ${manifest.execution}`);
  }
  if (manifest.main !== "src/worker.ts") {
    throw new Error(`Expected main "src/worker.ts", got ${manifest.main}`);
  }
  if (!Array.isArray(manifest.capabilities) || manifest.capabilities.length === 0) {
    throw new Error("manifest.capabilities must be a non-empty array");
  }
  for (const cap of manifest.capabilities) {
    if (!cap || typeof cap.kind !== "string" || !ALLOWED_CAPABILITIES.has(cap.kind)) {
      throw new Error(`Disallowed capability in manifest: ${JSON.stringify(cap)}`);
    }
  }
  const contributes = manifest.contributes || {};
  for (const key of FORBIDDEN_CONTRIBUTES_KEYS) {
    if (hasNonEmptyValue(contributes[key])) {
      throw new Error(`Forbidden contributes key in manifest: ${key}`);
    }
  }
  if (Array.isArray(contributes.commands)) {
    for (const cmd of contributes.commands) {
      if (cmd && hasNonEmptyValue(cmd.replaces)) {
        throw new Error(`Command with replaces is forbidden: ${JSON.stringify(cmd)}`);
      }
    }
  }

  const rawMinOrca = String(manifest.engines?.orca || "").trim().replace(/^>=\s*/, "");
  if (!STRICT_STABLE_SEMVER_RE.test(rawMinOrca)) {
    throw new Error(`manifest.engines.orca must normalize to strict SemVer, got: ${manifest.engines?.orca}`);
  }

  // 3. Collect & validate runtime files
  const relPaths = ["orca-plugin.json"];
  if (fs.existsSync(path.join(rootDir, "tsconfig.json"))) {
    relPaths.push("tsconfig.json");
  }
  walkDir(rootDir, "assets", relPaths);
  walkDir(rootDir, "src", relPaths);

  // Deterministic code-point sort
  relPaths.sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));

  if (relPaths.length === 0 || relPaths.length > MAX_BUNDLE_FILES) {
    throw new Error(`Bundle file count ${relPaths.length} out of bounds (1..${MAX_BUNDLE_FILES})`);
  }

  const seenLower = new Set();
  const packedFiles = [];
  let totalDecodedBytes = 0;

  for (const relPath of relPaths) {
    assertSafeRelativePath(relPath);
    const lower = relPath.toLowerCase();
    if (seenLower.has(lower)) {
      throw new Error(`Case-insensitive duplicate file path: ${relPath}`);
    }
    seenLower.add(lower);

    const bytes = fs.readFileSync(path.join(rootDir, relPath));
    if (bytes.byteLength > MAX_SINGLE_FILE_BYTES) {
      throw new Error(`File ${relPath} exceeds ${MAX_SINGLE_FILE_BYTES} bytes (${bytes.byteLength})`);
    }
    totalDecodedBytes += bytes.byteLength;
    if (totalDecodedBytes > MAX_TOTAL_DECODED_BYTES) {
      throw new Error(`Total decoded bytes ${totalDecodedBytes} exceeds ${MAX_TOTAL_DECODED_BYTES}`);
    }
    if (lower.endsWith(".png") && !bytes.subarray(0, PNG_MAGIC.length).equals(PNG_MAGIC)) {
      throw new Error(`Invalid PNG magic bytes in ${relPath}`);
    }

    packedFiles.push({
      path: relPath,
      size: bytes.byteLength,
      sha256: sha256Hex(bytes),
      base64: bytes.toString("base64"),
    });
  }

  // Required files check
  const packedSet = new Set(packedFiles.map((f) => f.path));
  for (const reqPath of ["orca-plugin.json", manifest.main]) {
    if (!packedSet.has(reqPath)) {
      throw new Error(`Missing required file: ${reqPath}`);
    }
  }
  if (Array.isArray(contributes.panels)) {
    for (const panel of contributes.panels) {
      if (panel?.entry && !packedSet.has(panel.entry)) {
        throw new Error(`Missing panel entry file: ${panel.entry}`);
      }
    }
  }
  if (typeof manifest.icon === "string" && manifest.icon && !packedSet.has(manifest.icon)) {
    throw new Error(`Missing icon file: ${manifest.icon}`);
  }

  // 4. Build deterministic .bundle.json.gz
  const bundlePayload = {
    schemaVersion: 1,
    pluginId: "wallet",
    version,
    minOrca: rawMinOrca,
    publishedAt: opts.publishedAt,
    files: packedFiles,
  };
  const jsonBuf = Buffer.from(JSON.stringify(bundlePayload), "utf8");
  if (jsonBuf.byteLength > MAX_UNCOMPRESSED_JSON_BYTES) {
    throw new Error(`Uncompressed bundle JSON exceeds ${MAX_UNCOMPRESSED_JSON_BYTES} bytes`);
  }

  const gzBuf = zlib.gzipSync(jsonBuf, { level: 9 });
  // Zero gzip header mtime (bytes 4..7) and set OS byte (byte 9) to unknown (0xff) for determinism
  gzBuf[4] = 0;
  gzBuf[5] = 0;
  gzBuf[6] = 0;
  gzBuf[7] = 0;
  gzBuf[9] = 0xff;

  if (gzBuf.byteLength > MAX_COMPRESSED_BUNDLE_BYTES) {
    throw new Error(
      `Compressed bundle exceeds ${MAX_COMPRESSED_BUNDLE_BYTES} bytes (${gzBuf.byteLength})`,
    );
  }

  const bundleFilename = `orca-wallet-${version}.bundle.json.gz`;
  const bundleSha256 = sha256Hex(gzBuf);
  const bundleSize = gzBuf.byteLength;

  // 5. Sign canonical payload with WALLET_RELEASE_SIGNING_KEY and self-verify with pinned k1
  const signingKeyPem = (process.env.WALLET_RELEASE_SIGNING_KEY || "").trim();
  if (!signingKeyPem) {
    throw new Error("WALLET_RELEASE_SIGNING_KEY environment variable is required to sign release bundle");
  }
  const canonicalPayload = `token-matrix-orca-wallet-bundle-v1\nversion=${version}\nsha256=${bundleSha256}\nsize=${bundleSize}\n`;
  const canonicalBuf = Buffer.from(canonicalPayload, "utf8");

  const privateKey = crypto.createPrivateKey({
    key: signingKeyPem,
    format: "pem",
    type: "pkcs8",
  });
  const signatureBuf = crypto.sign(null, canonicalBuf, privateKey);
  const signature = signatureBuf.toString("base64");

  const pinnedPubKey = crypto.createPublicKey({
    key: Buffer.from(PINNED_PUBLIC_KEY_SPKI_B64, "base64"),
    format: "der",
    type: "spki",
  });
  const verified = crypto.verify(null, canonicalBuf, pinnedPubKey, signatureBuf);
  if (!verified) {
    throw new Error("Self-verification failed: signing key does not match pinned k1 public key!");
  }

  // 6. Write release artifacts
  const summary = (opts.summary || "优化体验与稳定性").trim().slice(0, 140) || "优化体验与稳定性";
  const releaseManifest = {
    schemaVersion: 1,
    repo: REPO,
    tag: `v${version}`,
    version,
    prerelease: false,
    minOrca: rawMinOrca,
    summary,
    requiresReconsent: Boolean(opts.requiresReconsent),
    bundleFilename,
    bundleSha256,
    bundleSize,
    signatureKeyId: SIGNING_KEY_ID,
    signature,
    publishedAt: opts.publishedAt,
  };

  const outDir = path.resolve(rootDir, opts.outDir);
  fs.mkdirSync(outDir, { recursive: true });

  const bundleOutPath = path.join(outDir, bundleFilename);
  const manifestOutPath = path.join(outDir, "orca-wallet-manifest.json");
  const sumsOutPath = path.join(outDir, "SHA256SUMS.txt");

  fs.writeFileSync(bundleOutPath, gzBuf);
  const manifestOutBuf = Buffer.from(`${JSON.stringify(releaseManifest, null, 2)}\n`, "utf8");
  fs.writeFileSync(manifestOutPath, manifestOutBuf);

  const manifestSha256 = sha256Hex(manifestOutBuf);
  const sumsContent = `${bundleSha256}  ${bundleFilename}\n${manifestSha256}  orca-wallet-manifest.json\n`;
  fs.writeFileSync(sumsOutPath, sumsContent, "utf8");

  console.log(
    `Packed and signed ${bundleFilename} (${bundleSize} bytes, ${packedFiles.length} files, sha256=${bundleSha256}, keyId=${SIGNING_KEY_ID}).`,
  );
}

main();
