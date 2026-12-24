#!/usr/bin/env bun
/**
 * Zero-dependency validator for MarrowMC/registry.
 *
 * Usage:
 *   bun scripts/validate.ts                    # validate all entries + self-test BLAKE3
 *   bun scripts/validate.ts --self-test        # run BLAKE3 + ZIP + policy unit checks
 *   bun scripts/validate.ts --base <git-ref> [--author <github-login>] [--fetch-new] [--json]
 *
 * Exit 0 on valid. When --json is set, prints:
 *   { "ok": true, "auto_merge_eligible": boolean, "reason": string, "checked": number }
 */
import { readdirSync, readFileSync, existsSync } from "node:fs";
import { join, basename } from "node:path";
import { execFileSync } from "node:child_process";

const ALLOWED_HOSTS = new Set(["github.com", "codeberg.org", "gitlab.com"]);
const ALLOWED_CATEGORIES = new Set(["tech", "visuals", "utility", "library"]);
const ALLOWED_SIDES = new Set(["both", "client", "server"]);
const ALLOWED_LAYER_KINDS = new Set(["code", "assets", "lang", "audio", "overrides"]);
const ALLOWED_LICENSES = new Set([
  "MIT",
  "Apache-2.0",
  "BSD-2-Clause",
  "BSD-3-Clause",
  "CC0-1.0",
  "Unlicense",
  "ISC",
  "Zlib",
  "MPL-2.0",
  "LGPL-3.0-only",
  "LGPL-3.0-or-later",
  "GPL-3.0-only",
  "GPL-3.0-or-later",
  "MIT / CC0-1.0",
  "MIT OR Apache-2.0",
  "MIT AND CC0-1.0",
]);
const HOST_CAPS = new Set(["Fs", "NetRaw", "Process"]);
const ID_RE = /^[a-z][a-z0-9-]{1,62}$/;
const SEMVER_RE = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;
const HEX64_RE = /^[0-9a-f]{64}$/;
const DATE_RE = /^\d{4}-\d{2}-\d{2}$/;
const LOGIN_RE = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$/;
const MAX_LAYER_BYTES = 128 * 1024 * 1024;
const MAX_CODE_BYTES = 64 * 1024 * 1024;
const MAX_ZIP_ENTRIES = 16384;
const MAX_ZIP_RATIO = 100;
const FORBIDDEN_EXTS = [".dll", ".so", ".dylib", ".exe", ".class", ".jar", ".wasm"];
const ALLOWED_TONEMAPS = new Set(["aces", "agx", "neutral"]);
const LOOK_PARAM_BOUNDS: Record<string, [number, number]> = {
  warmth: [-0.8, 0.8],
  exposure: [0.5, 2.0],
  bloom: [0.0, 1.5],
  contrast: [0.7, 1.5],
  saturation: [0.0, 1.8],
  fog: [0.0, 1.5],
  vignette: [0.0, 1.0],
};
// Gate full native shader packs until the Vulkan/Metal bloodstream-v1 format is locked.
const NATIVE_SHADER_PACKS_OPEN = false;

export function isLegacyIrisShaderPath(name: string): boolean {
  const lower = name.toLowerCase();
  const base = lower.slice(lower.lastIndexOf("/") + 1);
  if (base === "shaders.properties" || base === "block.properties" || base === "entity.properties") return true;
  if (/^(gbuffers_[a-z0-9_]+|composited*|deferredd*|final|shadow|shadowcompd*|prepared*).(vsh|fsh|gsh|csh)$/.test(base)) {
    return true;
  }
  return false;
}

// ---------------------------------------------------------------------------
// Minimal, exact BLAKE3-256 (standard unkeyed mode, zero dependencies)
// ---------------------------------------------------------------------------
const IV = new Uint32Array([
  0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
  0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
]);
const MSG_PERM = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];
const CHUNK_START = 1;
const CHUNK_END = 2;
const PARENT = 4;
const ROOT = 8;

function rotr(x: number, n: number): number {
  return (x >>> n) | (x << (32 - n));
}

function g(s: Uint32Array, a: number, b: number, c: number, d: number, mx: number, my: number): void {
  s[a] = (s[a] + s[b] + mx) | 0;
  s[d] = rotr(s[d] ^ s[a], 16);
  s[c] = (s[c] + s[d]) | 0;
  s[b] = rotr(s[b] ^ s[c], 12);
  s[a] = (s[a] + s[b] + my) | 0;
  s[d] = rotr(s[d] ^ s[a], 8);
  s[c] = (s[c] + s[d]) | 0;
  s[b] = rotr(s[b] ^ s[c], 7);
}

function round(s: Uint32Array, m: Uint32Array): void {
  g(s, 0, 4, 8, 12, m[0], m[1]);
  g(s, 1, 5, 9, 13, m[2], m[3]);
  g(s, 2, 6, 10, 14, m[4], m[5]);
  g(s, 3, 7, 11, 15, m[6], m[7]);
  g(s, 0, 5, 10, 15, m[8], m[9]);
  g(s, 1, 6, 11, 12, m[10], m[11]);
  g(s, 2, 7, 8, 13, m[12], m[13]);
  g(s, 3, 4, 9, 14, m[14], m[15]);
}

function compress(
  cv: Uint32Array,
  block: Uint32Array,
  counter: number,
  blockLen: number,
  flags: number
): Uint32Array {
  const s = new Uint32Array(16);
  for (let i = 0; i < 8; i++) s[i] = cv[i];
  s[8] = IV[0]; s[9] = IV[1]; s[10] = IV[2]; s[11] = IV[3];
  s[12] = counter >>> 0;
  s[13] = Math.floor(counter / 0x100000000) >>> 0;
  s[14] = blockLen >>> 0;
  s[15] = flags >>> 0;
  const m = new Uint32Array(block);
  const tmp = new Uint32Array(16);
  for (let r = 0; r < 7; r++) {
    round(s, m);
    if (r < 6) {
      for (let i = 0; i < 16; i++) tmp[i] = m[MSG_PERM[i]];
      m.set(tmp);
    }
  }
  for (let i = 0; i < 8; i++) {
    s[i] ^= s[i + 8];
    s[i + 8] ^= cv[i];
  }
  return s;
}

function wordsFromBytes(buf: Uint8Array, off: number, len: number): Uint32Array {
  const w = new Uint32Array(16);
  for (let i = 0; i < len; i++) {
    w[i >> 2] |= buf[off + i] << ((i & 3) * 8);
  }
  return w;
}

interface B3Out {
  cv: Uint32Array;
  block: Uint32Array;
  counter: number;
  blockLen: number;
  flags: number;
}

function chunkOutput(input: Uint8Array, off: number, len: number, counter: number): B3Out {
  let cv = new Uint32Array(IV);
  let pos = 0;
  let blocks = 0;
  while (len - pos > 64) {
    const bw = wordsFromBytes(input, off + pos, 64);
    cv = compress(cv, bw, counter, 64, blocks === 0 ? CHUNK_START : 0).subarray(0, 8);
    pos += 64;
    blocks++;
  }
  const rem = len - pos;
  const bw = wordsFromBytes(input, off + pos, rem);
  const flags = (blocks === 0 ? CHUNK_START : 0) | CHUNK_END;
  return { cv, block: bw, counter, blockLen: rem, flags };
}

function parentOutput(left: Uint32Array, right: Uint32Array): B3Out {
  const block = new Uint32Array(16);
  block.set(left, 0);
  block.set(right, 8);
  return { cv: IV, block, counter: 0, blockLen: 64, flags: PARENT };
}

function chainingValue(o: B3Out): Uint32Array {
  return compress(o.cv, o.block, o.counter, o.blockLen, o.flags).subarray(0, 8);
}

export function blake3Hex(input: Uint8Array): string {
  const stack: Uint32Array[] = [];
  let pos = 0;
  let chunkIdx = 0;
  while (input.length - pos > 1024) {
    let newCv = chainingValue(chunkOutput(input, pos, 1024, chunkIdx));
    let total = chunkIdx + 1;
    while ((total & 1) === 0) {
      newCv = chainingValue(parentOutput(stack.pop()!, newCv));
      total >>>= 1;
    }
    stack.push(newCv);
    pos += 1024;
    chunkIdx++;
  }
  let out = chunkOutput(input, pos, input.length - pos, chunkIdx);
  while (stack.length > 0) {
    out = parentOutput(stack.pop()!, chainingValue(out));
  }
  const root = compress(out.cv, out.block, 0, out.blockLen, out.flags | ROOT);
  let hex = "";
  for (let i = 0; i < 8; i++) {
    const w = root[i];
    for (let b = 0; b < 4; b++) {
      hex += ((w >>> (b * 8)) & 0xff).toString(16).padStart(2, "0");
    }
  }
  return hex;
}

// ---------------------------------------------------------------------------
// ZIP Central Directory safety scan (no extraction, no execution)
// ---------------------------------------------------------------------------
export function hasForbiddenBinaryExt(name: string): boolean {
  const trimmed = name.replace(/[. ]+$/, "").toLowerCase();
  for (const ext of FORBIDDEN_EXTS) {
    if (trimmed.endsWith(ext)) return true;
  }
  const base = trimmed.slice(trimmed.lastIndexOf("/") + 1);
  return /\.so\.\d+(?:\.\d+)*$/.test(base);
}

export function scanZipSafety(buf: Uint8Array, requireManifest: boolean): string[] {
  const errs: string[] = [];
  if (buf.length < 22) return ["archive too small to be a ZIP"];
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  let eocd = -1;
  const minOff = Math.max(0, buf.length - 65557);
  for (let i = buf.length - 22; i >= minOff; i--) {
    if (dv.getUint32(i, true) === 0x06054b50) {
      eocd = i;
      break;
    }
  }
  if (eocd < 0) return ["missing ZIP end-of-central-directory record"];
  const count = dv.getUint16(eocd + 10, true);
  const cdOff = dv.getUint32(eocd + 16, true);
  if (count > MAX_ZIP_ENTRIES) return [`too many ZIP entries (${count} > ${MAX_ZIP_ENTRIES})`];
  if (cdOff >= buf.length) return ["invalid ZIP central directory offset"];

  let pos = cdOff;
  let totalUncomp = 0;
  let sawManifest = false;
  const dec = new TextDecoder("utf-8", { fatal: true });
  for (let i = 0; i < count; i++) {
    if (pos + 46 > buf.length || dv.getUint32(pos, true) !== 0x02014b50) {
      errs.push(`corrupt ZIP central directory header at entry ${i}`);
      break;
    }
    const flags = dv.getUint16(pos + 8, true);
    const method = dv.getUint16(pos + 10, true);
    const compSize = dv.getUint32(pos + 20, true);
    const uncompSize = dv.getUint32(pos + 24, true);
    const nameLen = dv.getUint16(pos + 28, true);
    const extraLen = dv.getUint16(pos + 30, true);
    const commentLen = dv.getUint16(pos + 32, true);
    const extAttrs = dv.getUint32(pos + 38, true);
    if (flags & 0x0001) errs.push(`encrypted ZIP entry ${i} is not allowed`);
    if (method !== 0 && method !== 8) errs.push(`unsupported ZIP method ${method} at entry ${i}`);
    const unixMode = (extAttrs >>> 16) & 0xf000;
    if (unixMode === 0xa000) errs.push(`symlink ZIP entry ${i} is not allowed`);
    if (pos + 46 + nameLen > buf.length) {
      errs.push(`truncated ZIP filename at entry ${i}`);
      break;
    }
    let name = "";
    try {
      name = dec.decode(buf.subarray(pos + 46, pos + 46 + nameLen));
    } catch {
      errs.push(`non-UTF-8 ZIP filename at entry ${i}`);
      break;
    }
    if (
      name.startsWith("/") ||
      name.includes("\\") ||
      name.includes(":") ||
      name.includes("\0") ||
      name.split("/").some((s) => s === ".." || s === ".")
    ) {
      errs.push(`unsafe ZIP path: ${name}`);
    }
    if (hasForbiddenBinaryExt(name)) {
      errs.push(`forbidden binary in archive (source-only policy): ${name}`);
    }
    if (compSize > 0 && uncompSize > compSize * MAX_ZIP_RATIO) {
      errs.push(`ZIP expansion ratio exceeds ${MAX_ZIP_RATIO}x: ${name}`);
    }
    totalUncomp += uncompSize;
    if (totalUncomp > MAX_LAYER_BYTES * 2) {
      errs.push(`ZIP total uncompressed size exceeds cap`);
      break;
    }
    if (name === "marrow.blood") sawManifest = true;
    pos += 46 + nameLen + extraLen + commentLen;
  }
  if (requireManifest && !sawManifest) {
    errs.push("code layer is missing root marrow.blood");
  }
  return errs;
}

// ---------------------------------------------------------------------------
// Schema & policy checks
// ---------------------------------------------------------------------------
function isAllowedDownloadUrl(raw: unknown): boolean {
  if (typeof raw !== "string") return false;
  try {
    const u = new URL(raw);
    return u.protocol === "https:" && !u.username && !u.password && ALLOWED_HOSTS.has(u.hostname.toLowerCase());
  } catch {
    return false;
  }
}

function isHttpsUrl(raw: unknown): boolean {
  if (typeof raw !== "string") return false;
  try {
    const u = new URL(raw);
    return u.protocol === "https:" && !u.username && !u.password;
  } catch {
    return false;
  }
}

function validateOwners(owners: unknown, ctx: string, errs: string[]): void {
  if (!Array.isArray(owners) || owners.length === 0) {
    errs.push(`${ctx}: owners must be a non-empty array of GitHub usernames`);
    return;
  }
  for (const o of owners) {
    if (typeof o !== "string" || !LOGIN_RE.test(o)) {
      errs.push(`${ctx}: invalid GitHub username in owners: ${String(o)}`);
    }
  }
}

function validateMod(obj: any, fileId: string, errs: string[]): void {
  const ctx = `mods/${fileId}.json`;
  if (!obj || typeof obj !== "object") { errs.push(`${ctx}: must be a JSON object`); return; }
  if (obj.schema !== 1) errs.push(`${ctx}: schema must be 1`);
  if (obj.id !== fileId || !ID_RE.test(obj.id)) errs.push(`${ctx}: id must match filename and ${ID_RE}`);
  if (typeof obj.name !== "string" || obj.name.trim().length < 2 || obj.name.length > 64) {
    errs.push(`${ctx}: name must be 2..64 chars`);
  }
  if (typeof obj.summary !== "string" || obj.summary.trim().length < 8 || obj.summary.length > 160) {
    errs.push(`${ctx}: summary must be 8..160 chars`);
  }
  if (!ALLOWED_CATEGORIES.has(obj.category)) errs.push(`${ctx}: invalid category '${obj.category}'`);
  if (!ALLOWED_SIDES.has(obj.side)) errs.push(`${ctx}: invalid side '${obj.side}'`);
  if (!ALLOWED_LICENSES.has(obj.license)) errs.push(`${ctx}: unsupported SPDX license '${obj.license}'`);
  if (typeof obj.author !== "string" || !obj.author.trim()) errs.push(`${ctx}: missing author`);
  if (typeof obj.official !== "boolean") errs.push(`${ctx}: official must be boolean`);
  if (typeof obj.needs_pc_access !== "boolean") errs.push(`${ctx}: needs_pc_access must be boolean`);
  if (!isAllowedDownloadUrl(obj.repo)) errs.push(`${ctx}: repo must be an HTTPS URL on github.com, codeberg.org, or gitlab.com`);
  if (obj.cover !== undefined && obj.cover !== null && !isHttpsUrl(obj.cover)) {
    errs.push(`${ctx}: cover must be an HTTPS URL or null`);
  }
  validateOwners(obj.owners, ctx, errs);
  if (!Array.isArray(obj.versions)) { errs.push(`${ctx}: versions must be an array`); return; }

  const seen = new Set<string>();
  for (const v of obj.versions) {
    const vc = `${ctx}@${v?.version}`;
    if (!v || typeof v !== "object") { errs.push(`${ctx}: invalid version entry`); continue; }
    if (typeof v.version !== "string" || !SEMVER_RE.test(v.version)) errs.push(`${vc}: invalid semver`);
    if (seen.has(v.version)) errs.push(`${vc}: duplicate version`);
    seen.add(v.version);
    if (typeof v.mc !== "string" || !v.mc.trim()) errs.push(`${vc}: missing mc version`);
    if (typeof v.released !== "string" || !DATE_RE.test(v.released)) errs.push(`${vc}: released must be YYYY-MM-DD`);
    if (v.yanked !== undefined && typeof v.yanked !== "boolean") errs.push(`${vc}: yanked must be boolean`);
    if (!Array.isArray(v.caps) || v.caps.some((c: unknown) => typeof c !== "string")) {
      errs.push(`${vc}: caps must be an array of strings`);
    } else if (v.caps.some((c: string) => HOST_CAPS.has(c)) && !v.needs_pc_access) {
      errs.push(`${vc}: declares host capability (Fs/NetRaw/Process) so needs_pc_access must be true`);
    }
    if (!Array.isArray(v.layers) || v.layers.length === 0) {
      errs.push(`${vc}: layers must be a non-empty array`);
      continue;
    }
    let hasCode = false;
    for (const l of v.layers) {
      if (!ALLOWED_LAYER_KINDS.has(l?.kind)) errs.push(`${vc}: invalid layer kind '${l?.kind}'`);
      if (l?.kind === "code") hasCode = true;
      if (typeof l?.blake3 !== "string" || !HEX64_RE.test(l.blake3)) {
        errs.push(`${vc}: layer blake3 must be 64 lowercase hex chars`);
      }
      const cap = l?.kind === "code" ? MAX_CODE_BYTES : MAX_LAYER_BYTES;
      if (!Number.isSafeInteger(l?.size) || l.size <= 0 || l.size > cap) {
        errs.push(`${vc}: layer size must be 1..${cap}`);
      }
      if (!Array.isArray(l?.urls) || l.urls.length === 0 || !l.urls.every(isAllowedDownloadUrl)) {
        errs.push(`${vc}: layer urls must be non-empty HTTPS URLs on github.com, codeberg.org, or gitlab.com`);
      }
    }
    if (!hasCode) errs.push(`${vc}: must include a 'code' layer`);
  }
}

function validateLookParams(params: any, ctx: string, errs: string[]): void {
  if (!params || typeof params !== "object" || Array.isArray(params)) {
    errs.push(`${ctx}: params must be an object`);
    return;
  }
  for (const [k, val] of Object.entries(params)) {
    if (k === "tonemap") {
      if (typeof val !== "string" || !ALLOWED_TONEMAPS.has(val)) {
        errs.push(`${ctx}: invalid tonemap '${String(val)}'`);
      }
      continue;
    }
    const bounds = LOOK_PARAM_BOUNDS[k];
    if (!bounds) {
      errs.push(`${ctx}: unknown look param '${k}'`);
      continue;
    }
    if (typeof val !== "number" || !Number.isFinite(val) || val < bounds[0] || val > bounds[1]) {
      errs.push(`${ctx}: param '${k}' must be a finite number in [${bounds[0]}, ${bounds[1]}]`);
    }
  }
}

function validateShader(obj: any, fileId: string, errs: string[]): void {
  const ctx = `shaders/${fileId}.json`;
  if (!obj || typeof obj !== "object") { errs.push(`${ctx}: must be a JSON object`); return; }
  if (obj.schema !== 1) errs.push(`${ctx}: schema must be 1`);
  if (obj.id !== fileId || !ID_RE.test(obj.id)) errs.push(`${ctx}: id must match filename and ${ID_RE}`);
  if (typeof obj.name !== "string" || obj.name.trim().length < 2 || obj.name.length > 64) {
    errs.push(`${ctx}: name must be 2..64 chars`);
  }
  if (typeof obj.summary !== "string" || obj.summary.trim().length < 8 || obj.summary.length > 160) {
    errs.push(`${ctx}: summary must be 8..160 chars`);
  }
  if (obj.kind !== "look" && obj.kind !== "pack") {
    errs.push(`${ctx}: kind must be 'look' or 'pack'`);
  }
  if (obj.kind === "pack" && !NATIVE_SHADER_PACKS_OPEN) {
    errs.push(`${ctx}: full native shader packs (bloodstream-v1) are not open yet; submit a 'look' for now`);
  }
  if (typeof obj.author !== "string" || !obj.author.trim()) errs.push(`${ctx}: missing author`);
  if (typeof obj.official !== "boolean") errs.push(`${ctx}: official must be boolean`);
  if (!ALLOWED_LICENSES.has(obj.license)) errs.push(`${ctx}: unsupported SPDX license '${obj.license}'`);
  if (obj.requires !== "bloodstream") errs.push(`${ctx}: requires must be 'bloodstream'`);
  if (obj.before !== undefined && obj.before !== null && !isHttpsUrl(obj.before)) {
    errs.push(`${ctx}: before must be an HTTPS URL or null`);
  }
  if (obj.after !== undefined && obj.after !== null && !isHttpsUrl(obj.after)) {
    errs.push(`${ctx}: after must be an HTTPS URL or null`);
  }
  validateOwners(obj.owners, ctx, errs);
  if (!Array.isArray(obj.versions) || obj.versions.length === 0) {
    errs.push(`${ctx}: versions must be a non-empty array`);
    return;
  }
  const seen = new Set<string>();
  for (const v of obj.versions) {
    const vc = `${ctx}@${v?.version}`;
    if (typeof v?.version !== "string" || !SEMVER_RE.test(v.version)) errs.push(`${vc}: invalid semver`);
    if (seen.has(v.version)) errs.push(`${vc}: duplicate version`);
    seen.add(v.version);
    if (typeof v.released !== "string" || !DATE_RE.test(v.released)) errs.push(`${vc}: released must be YYYY-MM-DD`);
    if (obj.kind === "look") {
      if (v.layers !== undefined) errs.push(`${vc}: looks are pure inline params and cannot have external layers`);
      validateLookParams(v.params, vc, errs);
    } else if (obj.kind === "pack") {
      if (v.format !== "bloodstream-v1") errs.push(`${vc}: shader pack format must be 'bloodstream-v1' (no legacy Iris/OptiFine zips)`);
    }
  }
}

function validatePack(obj: any, fileId: string, modIds: Set<string>, shaderIds: Set<string>, errs: string[]): void {
  const ctx = `packs/${fileId}.json`;
  if (!obj || typeof obj !== "object") { errs.push(`${ctx}: must be a JSON object`); return; }
  if (obj.schema !== 1) errs.push(`${ctx}: schema must be 1`);
  if (obj.id !== fileId || !ID_RE.test(obj.id)) errs.push(`${ctx}: id must match filename and ${ID_RE}`);
  if (typeof obj.name !== "string" || obj.name.trim().length < 2 || obj.name.length > 64) {
    errs.push(`${ctx}: name must be 2..64 chars`);
  }
  if (typeof obj.summary !== "string" || obj.summary.trim().length < 8 || obj.summary.length > 160) {
    errs.push(`${ctx}: summary must be 8..160 chars`);
  }
  if (typeof obj.author !== "string" || !obj.author.trim()) errs.push(`${ctx}: missing author`);
  if (typeof obj.official !== "boolean") errs.push(`${ctx}: official must be boolean`);
  if (typeof obj.mc !== "string" || !obj.mc.trim()) errs.push(`${ctx}: missing mc`);
  if (obj.banner !== undefined && obj.banner !== null && !isHttpsUrl(obj.banner)) {
    errs.push(`${ctx}: banner must be an HTTPS URL or null`);
  }
  if (obj.recommended_shader !== undefined && obj.recommended_shader !== null) {
    if (typeof obj.recommended_shader !== "string" || !shaderIds.has(obj.recommended_shader)) {
      errs.push(`${ctx}: recommended_shader '${String(obj.recommended_shader)}' does not exist in shaders/`);
    }
  }
  validateOwners(obj.owners, ctx, errs);
  if (!Array.isArray(obj.versions)) { errs.push(`${ctx}: versions must be an array`); return; }
  const seen = new Set<string>();
  for (const v of obj.versions) {
    const vc = `${ctx}@${v?.version}`;
    if (typeof v?.version !== "string" || !SEMVER_RE.test(v.version)) errs.push(`${vc}: invalid semver`);
    if (seen.has(v.version)) errs.push(`${vc}: duplicate version`);
    seen.add(v.version);
    if (typeof v.released !== "string" || !DATE_RE.test(v.released)) errs.push(`${vc}: released must be YYYY-MM-DD`);
    if (!Array.isArray(v.mods) || v.mods.length === 0) {
      errs.push(`${vc}: mods must be a non-empty array`);
      continue;
    }
    const seenMods = new Set<string>();
    for (const m of v.mods) {
      if (typeof m?.id !== "string" || !modIds.has(m.id)) {
        errs.push(`${vc}: references unknown mod '${m?.id}'`);
      }
      if (seenMods.has(m?.id)) errs.push(`${vc}: duplicate mod '${m?.id}'`);
      seenMods.add(m?.id);
      if (typeof m?.version !== "string" || !SEMVER_RE.test(m.version)) {
        errs.push(`${vc}: invalid version for mod '${m?.id}'`);
      }
    }
  }
}

function stripYanked(v: any): string {
  const copy = { ...v };
  delete copy.yanked;
  return JSON.stringify(copy);
}

async function fetchAndVerifyLayer(layer: any, ctx: string, errs: string[]): Promise<void> {
  const url = layer.urls[0];
  const res = await fetch(url, { redirect: "follow", signal: AbortSignal.timeout(60_000) });
  if (!res.ok) {
    errs.push(`${ctx}: failed to fetch ${url} (HTTP ${res.status})`);
    return;
  }
  const finalUrl = new URL(res.url);
  if (finalUrl.protocol !== "https:") {
    errs.push(`${ctx}: redirect downgraded from HTTPS to ${finalUrl.protocol}`);
    return;
  }
  const bytes = new Uint8Array(await res.arrayBuffer());
  if (bytes.length !== layer.size) {
    errs.push(`${ctx}: size mismatch for ${url} (expected ${layer.size}, got ${bytes.length})`);
    return;
  }
  const actual = blake3Hex(bytes);
  if (actual !== layer.blake3) {
    errs.push(`${ctx}: blake3 mismatch for ${url} (expected ${layer.blake3}, got ${actual})`);
    return;
  }
  const zipErrs = scanZipSafety(bytes, layer.kind === "code");
  for (const ze of zipErrs) errs.push(`${ctx}: ${ze}`);
}

function runSelfTest(): void {
  // Official BLAKE3 test vectors (input[i] = i % 251, single and multi-chunk).
  const seq = (n: number) => Uint8Array.from({ length: n }, (_, i) => i % 251);
  const cases: [Uint8Array, string][] = [
    [seq(0), "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"],
    [seq(1), "2d3adedff11b61f14c886e35afa036736dcd87a74d27b5c1510225d0f592e213"],
    [seq(63), "e9bc37a594daad83be9470df7f7b3798297c3d834ce80ba85d6e207627b7db7b"],
    [seq(64), "4eed7141ea4a5cd4b788606bd23f46e212af9cacebacdc7d1f4c6dc7f2511b98"],
    [seq(65), "de1e5fa0be70df6d2be8fffd0e99ceaa8eb6e8c93a63f2d8d1c30ecb6b263dee"],
    [seq(1024), "42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af7"],
    [seq(1025), "d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444"],
    [seq(2048), "e776b6028c7cd22a4d0ba182a8bf62205d2ef576467e838ed6f2529b85fba24a"],
    [seq(2049), "5f4d72f40d7a5f82b15ca2b2e44b1de3c2ef86c426c95c1af0b6879522563030"],
  ];
  for (const [input, want] of cases) {
    const got = blake3Hex(input);
    if (got !== want) throw new Error(`BLAKE3 vector len=${input.length} failed: got ${got}, want ${want}`);
  }
  if (!hasForbiddenBinaryExt("evil.DLL ")) throw new Error("expected evil.DLL to be rejected");
  if (!hasForbiddenBinaryExt("libfoo.so.1.2")) throw new Error("expected libfoo.so.1.2 to be rejected");
  if (hasForbiddenBinaryExt("src/lib.blood")) throw new Error("expected src/lib.blood to be allowed");
  if (isAllowedDownloadUrl("http://github.com/a/b")) throw new Error("expected http:// to be rejected");
  if (isAllowedDownloadUrl("https://evil.example/a")) throw new Error("expected unknown host to be rejected");
  if (!isAllowedDownloadUrl("https://github.com/MarrowMC/laserio/releases/download/v0.1.0/a.marrow")) {
    throw new Error("expected github.com release URL to be allowed");
  }
  if (!isLegacyIrisShaderPath("shaders/gbuffers_terrain.fsh")) throw new Error("expected gbuffers_terrain.fsh rejected");
  if (!isLegacyIrisShaderPath("shaders/shaders.properties")) throw new Error("expected shaders.properties rejected");
  if (isLegacyIrisShaderPath("shader.blood")) throw new Error("expected shader.blood allowed");
}

async function main(): Promise<void> {
  const args = process.argv.slice(2);
  const jsonMode = args.includes("--json");
  const fetchNew = args.includes("--fetch-new");
  const selfTestOnly = args.includes("--self-test");
  const baseIdx = args.indexOf("--base");
  const baseRef = baseIdx >= 0 ? args[baseIdx + 1] : "";
  const authorIdx = args.indexOf("--author");
  const prAuthor = authorIdx >= 0 ? (args[authorIdx + 1] ?? "").toLowerCase() : "";

  runSelfTest();
  if (selfTestOnly) {
    console.log("self-test ok");
    return;
  }

  const errs: string[] = [];
  const modsDir = "mods";
  const packsDir = "packs";
  const shadersDir = "shaders";
  const modFiles = existsSync(modsDir) ? readdirSync(modsDir).filter((f) => f.endsWith(".json")).sort() : [];
  const packFiles = existsSync(packsDir) ? readdirSync(packsDir).filter((f) => f.endsWith(".json")).sort() : [];
  const shaderFiles = existsSync(shadersDir) ? readdirSync(shadersDir).filter((f) => f.endsWith(".json")).sort() : [];
  const modIds = new Set(modFiles.map((f) => basename(f, ".json")));
  const shaderIds = new Set(shaderFiles.map((f) => basename(f, ".json")));

  for (const f of modFiles) {
    const raw = readFileSync(join(modsDir, f), "utf8");
    if (raw.includes("\u2014")) errs.push(`mods/${f}: contains em dash (U+2014)`);
    try {
      validateMod(JSON.parse(raw), basename(f, ".json"), errs);
    } catch (e: any) {
      errs.push(`mods/${f}: invalid JSON (${e.message})`);
    }
  }
  for (const f of packFiles) {
    const raw = readFileSync(join(packsDir, f), "utf8");
    if (raw.includes("\u2014")) errs.push(`packs/${f}: contains em dash (U+2014)`);
    try {
      validatePack(JSON.parse(raw), basename(f, ".json"), modIds, shaderIds, errs);
    } catch (e: any) {
      errs.push(`packs/${f}: invalid JSON (${e.message})`);
    }
  }

  for (const f of shaderFiles) {
    const raw = readFileSync(join(shadersDir, f), "utf8");
    if (raw.includes("\u2014")) errs.push(`shaders/${f}: contains em dash (U+2014)`);
    try {
      validateShader(JSON.parse(raw), basename(f, ".json"), errs);
    } catch (e: any) {
      errs.push(`shaders/${f}: invalid JSON (${e.message})`);
    }
  }

  let autoMerge = Boolean(baseRef && prAuthor);
  let reason = "owner update with no widened permissions";

  if (baseRef) {
    const diffOut = execFileSync("git", ["diff", "--name-status", `${baseRef}...HEAD`], { encoding: "utf8" }).trim();
    const lines = diffOut ? diffOut.split("\n") : [];
    if (lines.length === 0) {
      autoMerge = false;
      reason = "no changed files";
    }
    for (const line of lines) {
      const [status, file] = line.split("\t");
      const isEntry = /^(mods|packs|shaders)\/[a-z][a-z0-9-]{1,62}\.json$/.test(file ?? "");
      if (!isEntry) {
        autoMerge = false;
        reason = `touches non-entry file: ${file}`;
        continue;
      }
      if (status !== "M") {
        autoMerge = false;
        reason = status === "A" ? `new entry requires manual review: ${file}` : `deletion/rename requires manual review: ${file}`;
        if (status === "A" && fetchNew && file.startsWith("mods/")) {
          const cur = JSON.parse(readFileSync(file, "utf8"));
          for (const v of cur.versions ?? []) {
            for (const l of v.layers ?? []) {
              await fetchAndVerifyLayer(l, `${file}@${v.version}`, errs);
            }
          }
        }
        continue;
      }

      const prev = JSON.parse(execFileSync("git", ["show", `${baseRef}:${file}`], { encoding: "utf8" }));
      const cur = JSON.parse(readFileSync(file, "utf8"));
      const prevOwners = (prev.owners ?? []).map((o: string) => o.toLowerCase());
      const curOwners = (cur.owners ?? []).map((o: string) => o.toLowerCase());

      if (prAuthor && !prevOwners.includes(prAuthor)) {
        autoMerge = false;
        reason = `author '${prAuthor}' is not a listed owner of ${file}`;
      }
      if (JSON.stringify(prevOwners) !== JSON.stringify(curOwners) || prev.official !== cur.official) {
        autoMerge = false;
        reason = `owners or official flag changed in ${file}`;
      }
      if (cur.needs_pc_access && !prev.needs_pc_access) {
        autoMerge = false;
        reason = `requests PC access in ${file}`;
      }

      const prevVers = new Map<string, any>((prev.versions ?? []).map((v: any) => [v.version, v]));
      const curVers = new Map<string, any>((cur.versions ?? []).map((v: any) => [v.version, v]));
      for (const [ver, pv] of prevVers) {
        const cv = curVers.get(ver);
        if (!cv) {
          errs.push(`${file}: cannot delete published version ${ver} (set yanked: true instead)`);
        } else if (stripYanked(pv) !== stripYanked(cv)) {
          errs.push(`${file}: published version ${ver} is immutable (only 'yanked' may change)`);
        }
      }

      const prevCaps = new Set<string>();
      for (const pv of prev.versions ?? []) {
        for (const c of pv.caps ?? []) prevCaps.add(c);
      }
      for (const [ver, cv] of curVers) {
        if (prevVers.has(ver)) continue;
        if (cv.needs_pc_access) {
          autoMerge = false;
          reason = `new version ${file}@${ver} requests PC access`;
        }
        if (file.startsWith("mods/")) {
          if (prevCaps.size > 0 && (cv.caps ?? []).some((c: string) => !prevCaps.has(c))) {
            autoMerge = false;
            reason = `new version ${file}@${ver} adds new capabilities`;
          }
          if (fetchNew) {
            for (const l of cv.layers ?? []) {
              await fetchAndVerifyLayer(l, `${file}@${ver}`, errs);
            }
          }
        }
      }
    }
  }

  const ok = errs.length === 0;
  if (!ok) {
    autoMerge = false;
    reason = "validation failed";
  }

  if (jsonMode) {
    console.log(JSON.stringify({ ok, auto_merge_eligible: autoMerge, reason, checked: modFiles.length + packFiles.length + shaderFiles.length, errors: errs }));
  } else if (ok) {
    console.log(`ok: validated ${modFiles.length} mods, ${packFiles.length} packs, and ${shaderFiles.length} shaders (auto_merge_eligible=${autoMerge}: ${reason})`);
  } else {
    for (const e of errs) console.error(`error: ${e}`);
  }
  process.exit(ok ? 0 : 1);
}

main().catch((e) => {
  console.error(`fatal: ${e?.message ?? e}`);
  process.exit(1);
});