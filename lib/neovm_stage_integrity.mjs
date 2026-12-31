// Stage 1 Integrity Verifier & Strict --out-json Path Firewall (Node CLI side only).

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

export function sha256FileNoFollow(filePath) {
  const lst = fs.lstatSync(filePath);
  if (lst.isSymbolicLink() || !lst.isFile()) {
    throw new Error(`SECURITY_ERROR:SYMLINK_OR_NON_FILE:${filePath}`);
  }
  if (process.platform !== "win32" && (lst.mode & 0o002) !== 0) {
    throw new Error(`SECURITY_ERROR:WORLD_WRITABLE:${filePath}`);
  }
  const flags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0);
  const fd = fs.openSync(filePath, flags);
  try {
    return crypto.createHash("sha256").update(fs.readFileSync(fd)).digest("hex");
  } finally {
    fs.closeSync(fd);
  }
}

export function validateSafeOutJsonPath(rawPath, stageRoot) {
  if (!rawPath || typeof rawPath !== "string" || !rawPath.trim()) {
    throw new Error("SECURITY_ERROR:EMPTY_OUT_JSON_PATH");
  }
  const norm = path.resolve(rawPath);
  const lower = norm.toLowerCase();
  if (lower.endsWith(".csv")) {
    throw new Error(`SECURITY_ERROR:CSV_OUTPUT_FORBIDDEN:${norm}`);
  }
  if (!lower.endsWith(".json")) {
    throw new Error(`SECURITY_ERROR:OUT_JSON_MUST_END_JSON:${norm}`);
  }
  const baseLower = path.basename(norm).toLowerCase();
  const forbiddenNames = [".env", "secret", "token", "passwd", "shadow", "id_rsa", "id_ed25519"];
  for (const fn of forbiddenNames) {
    if (baseLower.includes(fn)) {
      throw new Error(`SECURITY_ERROR:SENSITIVE_OUT_FILENAME_BLOCKED:${norm}`);
    }
  }
  const blockedPrefixes = [
    "/etc",
    "/usr",
    "/bin",
    "/sbin",
    "/boot",
    "/root",
    "/proc",
    "/sys",
    "/dev",
    "/var/lib",
    "c:\\windows",
    "c:\\program files"
  ];
  const rawPosix = String(rawPath).trim().toLowerCase().replace(/\\/g, "/");
  const posixLower = lower.replace(/\\/g, "/");
  const driveStripped = posixLower.replace(/^[a-z]:/, "");
  for (const bp of blockedPrefixes) {
    const bpNorm = bp.replace(/\\/g, "/");
    if (
      posixLower === bpNorm ||
      posixLower.startsWith(bpNorm + "/") ||
      rawPosix === bpNorm ||
      rawPosix.startsWith(bpNorm + "/") ||
      driveStripped === bpNorm ||
      driveStripped.startsWith(bpNorm + "/")
    ) {
      throw new Error(`SECURITY_ERROR:SYSTEM_PATH_BLOCKED:${norm}`);
    }
  }
  if (/^[a-z]:\\[^\\]+$/i.test(norm)) {
    throw new Error(`SECURITY_ERROR:DRIVE_ROOT_FILE_BLOCKED:${norm}`);
  }
  if (stageRoot) {
    const absStage = path.resolve(stageRoot).toLowerCase();
    if (lower === absStage || lower.startsWith(absStage + path.sep)) {
      throw new Error(`SECURITY_ERROR:WRITE_INTO_STAGE_FORBIDDEN:${norm}`);
    }
  }
  const parsed = path.parse(norm);
  const relParts = norm.slice(parsed.root.length).split(path.sep).filter(Boolean);
  let cur = parsed.root;
  for (let i = 0; i < relParts.length; i += 1) {
    cur = path.join(cur, relParts[i]);
    let st = null;
    try {
      st = fs.lstatSync(cur);
    } catch (err) {
      if (err && err.code === "ENOENT") continue;
      throw err;
    }
    if (st.isSymbolicLink()) {
      throw new Error(`SECURITY_ERROR:SYMLINK_IN_OUT_PATH:${cur}`);
    }
  }
  return norm;
}

export function verifyStageIntegrity(stageRoot) {
  const absRoot = path.resolve(stageRoot);
  const sumsPath = path.join(absRoot, "SHA256SUMS.txt");
  const errors = [];
  if (!fs.existsSync(sumsPath)) {
    return { ok: false, stage_root: absRoot, verified_files: 0, errors: ["MISSING_SHA256SUMS_TXT"] };
  }

  let sumsText = "";
  try {
    sha256FileNoFollow(sumsPath);
    sumsText = fs.readFileSync(sumsPath, "utf8");
  } catch (err) {
    return { ok: false, stage_root: absRoot, verified_files: 0, errors: [err.message] };
  }

  const expectedMap = new Map();
  for (const rawLine of sumsText.split("\n")) {
    const line = rawLine.trim();
    if (!line) continue;
    const m = /^([0-9a-f]{64})  (.+)$/.exec(line);
    if (!m) {
      errors.push(`MALFORMED_SHA256SUMS_LINE:${line.slice(0, 80)}`);
      continue;
    }
    expectedMap.set(m[2], m[1]);
  }

  const actualFiles = [];
  const walk = (d) => {
    const entries = fs.readdirSync(d, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
    for (const ent of entries) {
      const full = path.join(d, ent.name);
      const lst = fs.lstatSync(full);
      if (lst.isSymbolicLink()) {
        errors.push(`SYMLINK_FORBIDDEN:${path.relative(absRoot, full)}`);
        continue;
      }
      if (ent.name === ".git" || ent.name === "wrangler.toml" || ent.name === "__pycache__" || ent.name.endsWith(".pyc")) {
        errors.push(`FORBIDDEN_ARTIFACT:${path.relative(absRoot, full)}`);
        continue;
      }
      if (lst.isDirectory()) {
        walk(full);
      } else if (lst.isFile()) {
        const rel = path.relative(absRoot, full).replace(/\\/g, "/");
        if (rel === "SHA256SUMS.txt") continue;
        actualFiles.push(rel);
      }
    }
  };
  walk(absRoot);

  const actualSet = new Set(actualFiles);
  for (const rel of actualFiles) {
    if (!expectedMap.has(rel)) {
      errors.push(`UNTRACKED_FILE:${rel}`);
    }
  }

  let verified = 0;
  for (const [rel, expHash] of expectedMap.entries()) {
    if (!actualSet.has(rel)) {
      errors.push(`MISSING_TRACKED_FILE:${rel}`);
      continue;
    }
    try {
      const actHash = sha256FileNoFollow(path.join(absRoot, rel));
      if (actHash !== expHash) {
        errors.push(`HASH_MISMATCH:${rel}`);
      } else {
        verified += 1;
      }
    } catch (err) {
      errors.push(`FILE_SECURITY_ERROR:${rel}:${err.message}`);
    }
  }

  return {
    ok: errors.length === 0 && verified === expectedMap.size && verified > 0,
    verified_files: verified,
    expected_files: expectedMap.size,
    sha256sums_sha256: sha256FileNoFollow(sumsPath),
    errors
  };
}
