import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import express, { type NextFunction, type Request, type Response } from 'express';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { ml_kem1024 } from '@noble/post-quantum/ml-kem.js';
import { createServer as createViteServer } from 'vite';
import {
  HEX_64_PATTERN,
  HEX_SALT_PATTERN,
  isValidAesGcmEnvelopeStrict,
  isValidBase64ExactLength,
  isValidKdfParamsStrict,
  ML_DSA_87_PUBLIC_KEY_BYTES,
  ML_DSA_87_SIGNATURE_BYTES,
  ML_KEM_1024_PUBLIC_KEY_BYTES,
  validateAuditEntrySchema,
  validateChunkManifestSchema,
  validateNewVaultEnvelopeSchema,
} from './src/COFRE-DIGITAL/Seguranca/SchemaValidator.ts';

const PORT = Number(process.env.PORT) || 3000;
const VAULT_ROOT = path.resolve(process.cwd(), 'vault_data');
const SAFE_ID_RE = /^[a-zA-Z0-9_-]{3,64}$/;
const SESSION_TTL_MS = 1000 * 60 * 60 * 4; // 4 horas em memória
const CHALLENGE_TTL_MS = 1000 * 60 * 3; // 3 minutos
const USED_CHALLENGE_TTL_MS = 1000 * 60 * 15; // 15 minutos
const MAX_ROLLING_BACKUPS = 3;
const MAX_CHUNK_UPLOAD_BYTES = 5 * 1024 * 1024; // 5 MiB (bloco + tag GCM)
const HTTPS_ENFORCED =
  process.env.NODE_ENV === 'production' && process.env.ENFORCE_HTTPS !== 'false';

fs.mkdirSync(VAULT_ROOT, { recursive: true });

interface SessionRecord {
  token: string;
  vaultId: string;
  expiresAt: number;
}

interface ChallengeRecord {
  id: string;
  vaultId: string;
  nonceB64: string;
  powDifficulty: number;
  expiresAt: number;
}

interface StoredAuditEntry {
  id: string;
  seq: number;
  timestamp: string;
  action: string;
  actor: string;
  details: string;
  prevHash: string;
  entryHash: string;
  signatureB64: string;
}

interface StoredSnapshotMeta {
  id: string;
  label: string;
  createdAt: string;
  fileCount: number;
  sizeBytes: number;
  bundleSha256: string;
}

interface StoredAuditChainTip {
  seq: number;
  entryHash: string;
}

interface StoredVaultEnvelope {
  id: string;
  name: string;
  createdAt: string;
  updatedAt: string;
  keyVersion: number;
  kdfParams: {
    memorySizeKiB: number;
    iterations: number;
    parallelism: number;
    hashLength: number;
  };
  saltHex: string;
  authPublicKeyB64?: string;
  authVerifierHash?: string;
  duressPublicKeyB64?: string;
  duressVerifierHash?: string;
  duressConfigured?: boolean;
  revision?: number;
  encryptedDirId?: string;
  passwordWrappedVaultKey: Record<string, unknown>;
  encryptedKeyring: Record<string, unknown>;
  kemPublicKeyB64: string;
  dsaPublicKeyB64: string;
  kemPublicKeyFingerprint: string;
  dsaPublicKeyFingerprint: string;
  encryptedMetadata: Record<string, unknown>;
  metadataOnionLayers?: Array<Record<string, unknown>>;
  defensePolicy?: {
    autoDestroyOnMaxAttempts: boolean;
    maxFailedAttempts: number;
    failedAttempts: number;
    inactivityDaysLimit: number;
    lockedInactivityHoursLimit?: number;
    lockedAt?: string | null;
    autoDestroyOnIntrusion?: boolean;
    lastSuccessfulUnlockAt: string;
    reactiveLayeringEnabled: boolean;
    reactiveLayersAdded: number;
    maxReactiveLayers: number;
    wipeWholeVaultOnTrigger: boolean;
  };
  auditChainTip?: StoredAuditChainTip;
  sealedAuditEntries?: Array<Record<string, unknown>>;
  sealedSnapshots?: Array<Record<string, unknown>>;
  auditLog: StoredAuditEntry[];
  snapshots: StoredSnapshotMeta[];
  canaryFileName?: string;
  canarySha256?: string;
  diskManifest?: Record<string, string>;
  destroyed?: boolean;
}

interface SecurityAlertRecordServer {
  id: string;
  timestamp: string;
  category:
    | 'MALWARE_UPLOAD'
    | 'RANSOMWARE_CANARY'
    | 'CORRUPCAO_DISCO'
    | 'ARQUIVO_ESTRANHO'
    | 'EXFILTRACAO'
    | 'RUNTIME_HOOK';
  severity: 'ALTO' | 'CRITICO';
  summary: string;
  ruleIds: string[];
}

interface AuthLockoutState {
  failures: number;
  lockedUntil: number;
  lastFailureAt: number;
}

interface ChunkUploadSession {
  vaultId: string;
  fileId: string;
  chunkCount: number;
  chunkSizeBytes: number;
  totalSizeBytes: number;
  uploadedIndices: Set<number>;
  createdAt: number;
}

const sessions = new Map<string, SessionRecord>();
const challenges = new Map<string, ChallengeRecord>();
const usedChallengeIds = new Map<string, number>();
const challengeFloodMap = new Map<string, number[]>();
const invalidSessionProbeCounts = new Map<string, number>();
const rateLimitBuckets = new Map<string, number[]>();
const authLockoutMap = new Map<string, AuthLockoutState>();
const fileReadBurstMap = new Map<string, number[]>();
const vaultSecurityAlerts = new Map<string, SecurityAlertRecordServer[]>();
const vaultLastScanMap = new Map<string, string>();
const chunkUploadSessions = new Map<string, ChunkUploadSession>();

const securityMetrics = {
  rateLimitBlockedCount: 0,
  replayAttemptsBlocked: 0,
  validationRejections: 0,
};

function assertSafeId(value: unknown, label: string): string {
  if (typeof value !== 'string' || !SAFE_ID_RE.test(value)) {
    throw new Error(`Identificador inválido para ${label}.`);
  }
  return value;
}

function resolveSafePath(baseDir: string, ...segments: string[]): string {
  const target = path.resolve(baseDir, ...segments);
  if (!target.startsWith(baseDir + path.sep)) {
    throw new Error('Acesso a caminho fora do diretório confinado bloqueado.');
  }
  return target;
}

function sha256HexServer(input: string): string {
  return crypto.createHash('sha256').update(input, 'utf-8').digest('hex');
}

function sha256HexBytesServer(bytes: Buffer): string {
  return crypto.createHash('sha256').update(bytes).digest('hex');
}

function getOpaqueVaultDirName(vaultId: string): string {
  const safeId = assertSafeId(vaultId, 'cofre');
  return `v_${sha256HexServer(`COFRE-DIR:${safeId}`).slice(0, 24)}`;
}

function getOpaqueItemFileName(vaultId: string, namespace: 'F' | 'S', itemId: string): string {
  const safeVaultId = assertSafeId(vaultId, 'cofre');
  const safeItemId = assertSafeId(itemId, namespace === 'F' ? 'arquivo' : 'snapshot');
  return `${sha256HexServer(`COFRE-${namespace}:${safeVaultId}:${safeItemId}`).slice(0, 32)}.qbin`;
}

function getVaultDir(vaultId: string): string {
  const safeId = assertSafeId(vaultId, 'cofre');
  const opaqueDir = resolveSafePath(VAULT_ROOT, getOpaqueVaultDirName(safeId));
  if (fs.existsSync(opaqueDir)) {
    return opaqueDir;
  }
  const legacyDir = resolveSafePath(VAULT_ROOT, safeId);
  if (fs.existsSync(legacyDir)) {
    return legacyDir;
  }
  return opaqueDir;
}

function getVaultFile(vaultId: string): string {
  const dir = getVaultDir(vaultId);
  const sealedPath = resolveSafePath(dir, 'meta.qenv');
  if (fs.existsSync(sealedPath)) return sealedPath;
  const legacyPath = resolveSafePath(dir, 'vault.json');
  if (fs.existsSync(legacyPath)) return legacyPath;
  return sealedPath;
}

function getEncryptedFilesDir(vaultId: string): string {
  const dir = getVaultDir(vaultId);
  const opaqueFiles = resolveSafePath(dir, 'd');
  const legacyFiles = resolveSafePath(dir, 'files');
  if (!fs.existsSync(opaqueFiles) && fs.existsSync(legacyFiles)) {
    return legacyFiles;
  }
  return opaqueFiles;
}

function getEncryptedSnapshotsDir(vaultId: string): string {
  const dir = getVaultDir(vaultId);
  const opaqueSnaps = resolveSafePath(dir, 's');
  const legacySnaps = resolveSafePath(dir, 'snapshots');
  if (!fs.existsSync(opaqueSnaps) && fs.existsSync(legacySnaps)) {
    return legacySnaps;
  }
  return opaqueSnaps;
}

function resolveVaultFileReadPath(vaultId: string, fileId: string): string | null {
  const dir = getVaultDir(vaultId);
  const fid = assertSafeId(fileId, 'arquivo');
  const opaquePath = resolveSafePath(dir, 'd', getOpaqueItemFileName(vaultId, 'F', fid));
  if (fs.existsSync(opaquePath)) return opaquePath;
  const legacyPath = resolveSafePath(dir, 'files', `${fid}.json`);
  if (fs.existsSync(legacyPath)) return legacyPath;
  return null;
}

function resolveVaultSnapshotReadPath(vaultId: string, snapshotId: string): string | null {
  const dir = getVaultDir(vaultId);
  const sid = assertSafeId(snapshotId, 'snapshot');
  const opaquePath = resolveSafePath(dir, 's', getOpaqueItemFileName(vaultId, 'S', sid));
  if (fs.existsSync(opaquePath)) return opaquePath;
  const legacyPath = resolveSafePath(dir, 'snapshots', `${sid}.json`);
  if (fs.existsSync(legacyPath)) return legacyPath;
  return null;
}

function atomicWriteFileSync(filePath: string, content: string | Buffer): void {
  const dir = path.dirname(filePath);
  fs.mkdirSync(dir, { recursive: true });
  const tmpPath = `${filePath}.tmp.${process.pid}.${crypto.randomBytes(6).toString('hex')}`;
  const fd = fs.openSync(tmpPath, 'w', 0o600);
  try {
    if (typeof content === 'string') {
      fs.writeFileSync(fd, content, 'utf-8');
    } else {
      fs.writeFileSync(fd, content);
    }
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  fs.renameSync(tmpPath, filePath);
}

function cleanupOrphanTempFiles(rootDir: string): number {
  if (!fs.existsSync(rootDir)) return 0;
  let removed = 0;
  for (const entry of fs.readdirSync(rootDir, { withFileTypes: true })) {
    const full = path.join(rootDir, entry.name);
    if (entry.isDirectory()) {
      removed += cleanupOrphanTempFiles(full);
    } else if (entry.isFile() && /\.tmp\.\d+\.[0-9a-f]{12}$/.test(entry.name)) {
      try {
        fs.unlinkSync(full);
        removed += 1;
      } catch {
        // ignora arquivo já removido
      }
    }
  }
  return removed;
}

function backupVaultMetaRolling(vaultDir: string): void {
  const metaPath = resolveSafePath(vaultDir, 'meta.qenv');
  if (!fs.existsSync(metaPath)) return;
  try {
    const currentRaw = fs.readFileSync(metaPath, 'utf-8');
    JSON.parse(currentRaw); // Só cria backup de estado válido
    const backupDir = resolveSafePath(vaultDir, 'backups');
    fs.mkdirSync(backupDir, { recursive: true });
    const stamp = `${Date.now()}-${crypto.randomBytes(3).toString('hex')}`;
    const backupPath = resolveSafePath(backupDir, `meta-${stamp}.qenv.bak`);
    atomicWriteFileSync(backupPath, currentRaw);

    const backups = fs
      .readdirSync(backupDir)
      .filter((name) => name.endsWith('.qenv.bak'))
      .sort()
      .reverse();
    for (const stale of backups.slice(MAX_ROLLING_BACKUPS)) {
      try {
        fs.unlinkSync(resolveSafePath(backupDir, stale));
      } catch {
        // ignora
      }
    }
  } catch {
    // Não sobrescreve backups bons com um meta.qenv corrompido
  }
}

function tryRecoverVaultFromBackups(vaultId: string, vaultDir: string): StoredVaultEnvelope | null {
  const backupDir = resolveSafePath(vaultDir, 'backups');
  if (!fs.existsSync(backupDir)) return null;
  const backups = fs
    .readdirSync(backupDir)
    .filter((name) => name.endsWith('.qenv.bak'))
    .sort()
    .reverse();

  for (const name of backups) {
    try {
      const raw = fs.readFileSync(resolveSafePath(backupDir, name), 'utf-8');
      const parsed = JSON.parse(raw) as StoredVaultEnvelope;
      if (parsed && parsed.id === vaultId) {
        atomicWriteFileSync(resolveSafePath(vaultDir, 'meta.qenv'), raw);
        pushVaultSecurityAlert(vaultId, {
          category: 'CORRUPCAO_DISCO',
          severity: 'CRITICO',
          summary: `Arquivo meta.qenv corrompido foi restaurado automaticamente a partir do backup atômico (${name}).`,
          ruleIds: ['DISK-ATOMIC-RECOVERY'],
        });
        return parsed;
      }
    } catch {
      // Tenta backup anterior
    }
  }
  return null;
}

function getChunkOpaquePrefix(vaultId: string, fileId: string): string {
  const safeVaultId = assertSafeId(vaultId, 'cofre');
  const safeItemId = assertSafeId(fileId, 'arquivo');
  return `chk_${sha256HexServer(`COFRE-CHUNK:${safeVaultId}:${safeItemId}`).slice(0, 20)}`;
}

function getChunkFileName(vaultId: string, fileId: string, index: number): string {
  return `${getChunkOpaquePrefix(vaultId, fileId)}_${String(index).padStart(6, '0')}.qbin`;
}

function readVault(vaultId: string): StoredVaultEnvelope {
  const filePath = getVaultFile(vaultId);
  if (!fs.existsSync(filePath)) {
    const recovered = tryRecoverVaultFromBackups(vaultId, getVaultDir(vaultId));
    if (recovered) return recovered;
    throw new Error('Cofre não encontrado.');
  }
  try {
    return JSON.parse(fs.readFileSync(filePath, 'utf-8')) as StoredVaultEnvelope;
  } catch {
    const recovered = tryRecoverVaultFromBackups(vaultId, getVaultDir(vaultId));
    if (recovered) return recovered;
    throw new Error('Metadados do cofre corrompidos e sem backup íntegro disponível.');
  }
}

function pushVaultSecurityAlert(
  vaultId: string,
  alert: Omit<SecurityAlertRecordServer, 'id' | 'timestamp'>
): SecurityAlertRecordServer {
  const entry: SecurityAlertRecordServer = {
    id: `sec-${Date.now().toString(36)}-${crypto.randomBytes(3).toString('hex')}`,
    timestamp: new Date().toISOString(),
    ...alert,
  };
  const existing = vaultSecurityAlerts.get(vaultId) ?? [];
  existing.unshift(entry);
  vaultSecurityAlerts.set(vaultId, existing.slice(0, 40));
  return entry;
}

function getCanaryFileName(vaultId: string): string {
  return `c_${sha256HexServer(`COFRE-CANARY:${vaultId}`).slice(0, 16)}.qbin`;
}

function syncVaultCanaryAndManifest(vault: StoredVaultEnvelope): void {
  if (vault.destroyed) return;
  const vaultDir = getVaultDir(vault.id);
  const dDir = resolveSafePath(vaultDir, 'd');
  const sDir = resolveSafePath(vaultDir, 's');
  fs.mkdirSync(dDir, { recursive: true });
  fs.mkdirSync(sDir, { recursive: true });

  const canaryName = vault.canaryFileName || getCanaryFileName(vault.id);
  const canaryPath = resolveSafePath(dDir, canaryName);
  if (!fs.existsSync(canaryPath)) {
    const decoyPayload = {
      format: 'COFRE-CANARY-v1',
      trapId: sha256HexServer(`TRAP:${vault.id}`).slice(0, 24),
      guard: crypto.randomBytes(48).toString('base64'),
    };
    const serializedCanary = JSON.stringify(decoyPayload);
    fs.writeFileSync(canaryPath, serializedCanary, 'utf-8');
    vault.canaryFileName = canaryName;
    vault.canarySha256 = sha256HexBytesServer(fs.readFileSync(canaryPath));
  } else if (!vault.canaryFileName || !vault.canarySha256) {
    vault.canaryFileName = canaryName;
    vault.canarySha256 = sha256HexBytesServer(fs.readFileSync(canaryPath));
  }

  const manifest: Record<string, string> = {};
  for (const sub of ['d', 's'] as const) {
    const subDir = resolveSafePath(vaultDir, sub);
    if (!fs.existsSync(subDir)) continue;
    for (const name of fs.readdirSync(subDir)) {
      if (name === canaryName) continue;
      if (!name.endsWith('.qbin') && !name.endsWith('.json')) continue;
      const fullPath = resolveSafePath(subDir, name);
      if (fs.statSync(fullPath).isFile()) {
        manifest[`${sub}/${name}`] = sha256HexBytesServer(fs.readFileSync(fullPath));
      }
    }
  }
  vault.diskManifest = manifest;
}

function scanVaultDiskSecurity(vault: StoredVaultEnvelope) {
  const vaultDir = getVaultDir(vault.id);
  const canaryName = vault.canaryFileName || getCanaryFileName(vault.id);
  const dDir = resolveSafePath(vaultDir, 'd');
  const canaryPath = resolveSafePath(dDir, canaryName);

  let canaryIntact = true;
  if (!vault.destroyed) {
    if (!fs.existsSync(canaryPath)) {
      canaryIntact = false;
    } else if (vault.canarySha256) {
      const actualCanaryHash = sha256HexBytesServer(fs.readFileSync(canaryPath));
      if (actualCanaryHash !== vault.canarySha256) {
        canaryIntact = false;
      }
    }
  }

  const corruptedFiles: string[] = [];
  const manifest = vault.diskManifest ?? {};
  for (const [relPath, expectedHash] of Object.entries(manifest)) {
    const parts = relPath.split('/');
    if (parts.length !== 2) continue;
    const fullPath = resolveSafePath(vaultDir, parts[0], parts[1]);
    if (!fs.existsSync(fullPath)) {
      corruptedFiles.push(`${relPath} (ausente)`);
      continue;
    }
    const actualHash = sha256HexBytesServer(fs.readFileSync(fullPath));
    if (actualHash !== expectedHash) {
      corruptedFiles.push(`${relPath} (hash alterado)`);
    }
  }

  const rogueFilesFound: string[] = [];
  const allowedRootNames = new Set([
    'meta.qenv',
    'vault.json',
    'zt_reports.qbin',
    'zt_journal.qbin',
    'zero_trace_reports.json',
    'zero_trace_journal.json',
    'd',
    's',
    'backups',
    'files',
    'snapshots',
  ]);
  if (fs.existsSync(vaultDir)) {
    for (const entry of fs.readdirSync(vaultDir, { withFileTypes: true })) {
      if (!allowedRootNames.has(entry.name)) {
        rogueFilesFound.push(entry.name);
      }
    }
  }
  for (const sub of ['d', 's'] as const) {
    const subDir = resolveSafePath(vaultDir, sub);
    if (!fs.existsSync(subDir)) continue;
    for (const entry of fs.readdirSync(subDir, { withFileTypes: true })) {
      if (entry.isDirectory()) {
        rogueFilesFound.push(`${sub}/${entry.name}/`);
        continue;
      }
      if (!entry.name.endsWith('.qbin') && !entry.name.endsWith('.json')) {
        rogueFilesFound.push(`${sub}/${entry.name}`);
      }
    }
  }

  if (!canaryIntact) {
    pushVaultSecurityAlert(vault.id, {
      category: 'RANSOMWARE_CANARY',
      severity: 'CRITICO',
      summary: `Isca anti-ransomware (${canaryName}) foi alterada ou removida fora do protocolo do cofre.`,
      ruleIds: ['DISK-CANARY-TAMPER'],
    });
  }
  if (corruptedFiles.length > 0) {
    pushVaultSecurityAlert(vault.id, {
      category: 'CORRUPCAO_DISCO',
      severity: 'CRITICO',
      summary: `Integridade divergente detectada em ${corruptedFiles.length} arquivo(s) cifrado(s): ${corruptedFiles.slice(0, 3).join(', ')}`,
      ruleIds: ['DISK-MANIFEST-MISMATCH'],
    });
  }
  if (rogueFilesFound.length > 0) {
    pushVaultSecurityAlert(vault.id, {
      category: 'ARQUIVO_ESTRANHO',
      severity: 'ALTO',
      summary: `Arquivo(s) não autorizado(s) detectado(s) no diretório do cofre: ${rogueFilesFound.slice(0, 3).join(', ')}`,
      ruleIds: ['DISK-ROGUE-FILE'],
    });
  }

  const nowIso = new Date().toISOString();
  vaultLastScanMap.set(vault.id, nowIso);
  const alerts = vaultSecurityAlerts.get(vault.id) ?? [];

  const activeLockouts = Array.from(authLockoutMap.values()).filter(
    (st) => st.lockedUntil > Date.now()
  ).length;

  return {
    vaultId: vault.id,
    shieldActive: true,
    canaryIntact,
    canaryFileName: canaryName,
    manifestIntegrityOk: corruptedFiles.length === 0,
    trackedFilesCount: Object.keys(manifest).length,
    rogueFilesFound,
    corruptedFiles,
    exfiltrationGuardActive: true,
    cspAndHeadersActive: true,
    blockedThreatsCount: alerts.length,
    lastScanAt: nowIso,
    recentAlerts: alerts.slice(0, 12),
    rateLimitBlockedCount: securityMetrics.rateLimitBlockedCount,
    activeLockouts,
    replayAttemptsBlocked: securityMetrics.replayAttemptsBlocked,
    validationRejections: securityMetrics.validationRejections,
    httpsEnforced: HTTPS_ENFORCED,
  };
}

function writeVault(vault: StoredVaultEnvelope): void {
  const vaultDir = getVaultDir(vault.id);
  fs.mkdirSync(resolveSafePath(vaultDir, 'd'), { recursive: true });
  fs.mkdirSync(resolveSafePath(vaultDir, 's'), { recursive: true });
  backupVaultMetaRolling(vaultDir);
  syncVaultCanaryAndManifest(vault);
  vault.revision = (typeof vault.revision === 'number' && Number.isInteger(vault.revision) ? vault.revision : 0) + 1;
  vault.encryptedDirId = getOpaqueVaultDirName(vault.id);
  atomicWriteFileSync(resolveSafePath(vaultDir, 'meta.qenv'), JSON.stringify(vault, null, 2));
  const legacyPath = resolveSafePath(vaultDir, 'vault.json');
  if (fs.existsSync(legacyPath)) {
    fs.unlinkSync(legacyPath);
  }
}

function timingSafeHexEqual(aHex: string, bHex: string): boolean {
  if (!/^[0-9a-fA-F]{64}$/.test(aHex) || !/^[0-9a-fA-F]{64}$/.test(bHex)) {
    return false;
  }
  const a = Buffer.from(aHex, 'hex');
  const b = Buffer.from(bHex, 'hex');
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

function sanitizeVaultForClient(vault: StoredVaultEnvelope): StoredVaultEnvelope {
  const copy: StoredVaultEnvelope = {
    ...vault,
    duressConfigured: Boolean(vault.duressPublicKeyB64 || vault.duressVerifierHash),
  };
  delete copy.duressVerifierHash;
  delete copy.duressPublicKeyB64;
  return copy;
}

function hasUnsafeProtoKeys(obj: unknown, depth = 0): boolean {
  if (depth > 20 || obj === null || typeof obj !== 'object') return false;
  if (Array.isArray(obj)) {
    return obj.some((item) => hasUnsafeProtoKeys(item, depth + 1));
  }
  for (const key of Object.keys(obj as Record<string, unknown>)) {
    if (key === '__proto__' || key === 'constructor' || key === 'prototype') {
      return true;
    }
    if (hasUnsafeProtoKeys((obj as Record<string, unknown>)[key], depth + 1)) {
      return true;
    }
  }
  return false;
}

function isValidKdfParamsServer(kdf: StoredVaultEnvelope['kdfParams'] | undefined): boolean {
  if (!kdf || typeof kdf !== 'object') return false;
  return (
    Number.isInteger(kdf.memorySizeKiB) &&
    kdf.memorySizeKiB >= 16384 &&
    kdf.memorySizeKiB <= 262144 &&
    Number.isInteger(kdf.iterations) &&
    kdf.iterations >= 2 &&
    kdf.iterations <= 20 &&
    Number.isInteger(kdf.parallelism) &&
    kdf.parallelism >= 1 &&
    kdf.parallelism <= 4 &&
    kdf.hashLength === 32
  );
}

function countLeadingZeroBitsServer(buf: Buffer): number {
  let zeros = 0;
  for (const byte of buf) {
    if (byte === 0) {
      zeros += 8;
    } else {
      zeros += Math.clz32(byte) - 24;
      break;
    }
  }
  return zeros;
}

function verifyProofOfWorkServer(
  nonceB64: string,
  powNonce: string | undefined,
  difficultyBits: number
): boolean {
  if (difficultyBits <= 0) return true;
  if (!powNonce || typeof powNonce !== 'string' || powNonce.length > 64) return false;
  const digest = crypto
    .createHash('sha256')
    .update(`${nonceB64}:${powNonce}`, 'utf-8')
    .digest();
  return countLeadingZeroBitsServer(digest) >= difficultyBits;
}

function getAuditChainTip(vault: StoredVaultEnvelope): StoredAuditChainTip {
  if (vault.auditChainTip && typeof vault.auditChainTip.seq === 'number') {
    return vault.auditChainTip;
  }
  if (Array.isArray(vault.auditLog) && vault.auditLog.length > 0) {
    const last = vault.auditLog[vault.auditLog.length - 1];
    return { seq: last.seq, entryHash: last.entryHash };
  }
  return {
    seq: 0,
    entryHash: '0000000000000000000000000000000000000000000000000000000000000000',
  };
}

function isFolderPqcContainerServer(value: unknown): value is {
  v: 2;
  format: 'COFRE-FOLDER-PQ-v2';
  outerEnvelope: Record<string, unknown>;
  layers: Array<Record<string, unknown>>;
} {
  return (
    Boolean(value) &&
    typeof value === 'object' &&
    (value as { format?: string }).format === 'COFRE-FOLDER-PQ-v2' &&
    Array.isArray((value as { layers?: unknown[] }).layers)
  );
}

function sealJsonServerPqc(
  data: unknown,
  kemPublicKeyB64: string,
  aadTag: string
): {
  v: 2;
  format: 'COFRE-FOLDER-PQ-v2';
  outerEnvelope: Record<string, unknown>;
  layers: Array<Record<string, unknown>>;
} {
  const kemPubBytes = new Uint8Array(Buffer.from(kemPublicKeyB64, 'base64'));
  const key = crypto.randomBytes(32);
  const serialized = Buffer.from(JSON.stringify(data), 'utf-8');
  const outerEnvelope = encryptAes256GcmServer(serialized, key, aadTag);

  const { cipherText, sharedSecret } = ml_kem1024.encapsulate(kemPubBytes);
  const wrappedLayerKey = encryptAes256GcmServer(
    key,
    Buffer.from(sharedSecret),
    `COFRE-FOLDER-KEY:${aadTag}`
  );

  key.fill(0);
  sharedSecret.fill(0);

  return {
    v: 2,
    format: 'COFRE-FOLDER-PQ-v2',
    outerEnvelope,
    layers: [
      {
        layerIndex: 1,
        algorithm: 'ML-KEM-1024+AES-256-GCM',
        encapsulatedKeyB64: Buffer.from(cipherText).toString('base64'),
        wrappedLayerKey,
        ivB64: outerEnvelope.ivB64,
        aadText: aadTag,
        addedAt: new Date().toISOString(),
        triggerReason: 'Cifragem integral de pasta e registro em disco',
      },
    ],
  };
}

function verifyAndAppendClientAuditEntry(
  vault: StoredVaultEnvelope,
  entry: StoredAuditEntry,
  overrideDsaPubB64?: string,
  overrideKemPubB64?: string
): void {
  const schemaCheck = validateAuditEntrySchema(entry);
  if (!schemaCheck.valid) {
    securityMetrics.validationRejections += 1;
    const err = new Error(`Registro de auditoria rejeitado: ${schemaCheck.reason}`) as Error & {
      isTamperIntrusion?: boolean;
    };
    err.isTamperIntrusion = true;
    throw err;
  }

  const tip = getAuditChainTip(vault);
  const expectedPrevHash = tip.entryHash;
  const expectedSeq = tip.seq + 1;

  if (entry.seq !== expectedSeq || entry.prevHash !== expectedPrevHash) {
    const err = new Error('Registro de auditoria rejeitado: sequência ou encadeamento inválido.') as Error & {
      isTamperIntrusion?: boolean;
    };
    err.isTamperIntrusion = true;
    throw err;
  }

  const payload = JSON.stringify({
    seq: entry.seq,
    timestamp: entry.timestamp,
    action: entry.action,
    actor: entry.actor,
    details: entry.details,
    prevHash: entry.prevHash,
  });
  const recomputed = sha256HexServer(payload);
  if (recomputed !== entry.entryHash) {
    const err = new Error('Registro de auditoria rejeitado: hash SHA-256 divergente.') as Error & {
      isTamperIntrusion?: boolean;
    };
    err.isTamperIntrusion = true;
    throw err;
  }

  const activeDsaPubB64 = overrideDsaPubB64 || vault.dsaPublicKeyB64;
  const activeKemPubB64 = overrideKemPubB64 || vault.kemPublicKeyB64;
  if (
    !isValidBase64ExactLength(activeDsaPubB64, ML_DSA_87_PUBLIC_KEY_BYTES) ||
    !isValidBase64ExactLength(activeKemPubB64, ML_KEM_1024_PUBLIC_KEY_BYTES)
  ) {
    securityMetrics.validationRejections += 1;
    throw new Error('Chaves públicas pós-quânticas com comprimento inválido.');
  }

  const dsaPub = new Uint8Array(Buffer.from(activeDsaPubB64, 'base64'));
  const sigBytes = new Uint8Array(Buffer.from(entry.signatureB64, 'base64'));
  const msgBytes = new TextEncoder().encode(entry.entryHash);
  if (!ml_dsa87.verify(sigBytes, msgBytes, dsaPub)) {
    const err = new Error('Registro de auditoria rejeitado: assinatura ML-DSA-87 inválida.') as Error & {
      isTamperIntrusion?: boolean;
    };
    err.isTamperIntrusion = true;
    throw err;
  }

  vault.sealedAuditEntries = Array.isArray(vault.sealedAuditEntries)
    ? vault.sealedAuditEntries
    : [];
  vault.sealedAuditEntries.push(sealJsonServerPqc(entry, activeKemPubB64, 'COFRE-AUDIT-v2'));
  vault.auditChainTip = { seq: entry.seq, entryHash: entry.entryHash };
  vault.auditLog = [];
}

function getClientIp(req: Request): string {
  return req.ip || req.socket.remoteAddress || 'unknown';
}

function getAuthLockoutKey(req: Request, vaultId: string): string {
  return `${getClientIp(req)}:${vaultId}`;
}

function checkProgressiveLockout(req: Request, vaultId: string, res: Response): boolean {
  const key = getAuthLockoutKey(req, vaultId);
  const state = authLockoutMap.get(key);
  if (!state) return false;
  const now = Date.now();
  if (state.lockedUntil > now) {
    const retryAfterSec = Math.max(1, Math.ceil((state.lockedUntil - now) / 1000));
    securityMetrics.rateLimitBlockedCount += 1;
    res.setHeader('Retry-After', String(retryAfterSec));
    res.status(429).json({
      error: `Bloqueio progressivo ativo contra força bruta. Aguarde ${retryAfterSec}s antes de tentar novamente.`,
      retryAfterSec,
      lockedUntil: new Date(state.lockedUntil).toISOString(),
    });
    return true;
  }
  return false;
}

function recordProgressiveAuthFailure(req: Request, vaultId: string): number {
  const key = getAuthLockoutKey(req, vaultId);
  const now = Date.now();
  const prev = authLockoutMap.get(key);
  const failures = (prev && now - prev.lastFailureAt < 15 * 60_000 ? prev.failures : 0) + 1;
  const backoffTableMs = [0, 5_000, 15_000, 30_000, 60_000, 120_000, 300_000, 900_000];
  const delayMs = backoffTableMs[Math.min(failures - 1, backoffTableMs.length - 1)];
  authLockoutMap.set(key, {
    failures,
    lastFailureAt: now,
    lockedUntil: delayMs > 0 ? now + delayMs : 0,
  });
  return delayMs;
}

function clearProgressiveAuthFailure(req: Request, vaultId: string): void {
  authLockoutMap.delete(getAuthLockoutKey(req, vaultId));
}

function computeLegacyHmacProofServer(
  verifierHashHex: string,
  vaultId: string,
  challengeId: string,
  nonceB64: string,
  powNonce: string
): string {
  const msg = `COFRE-LEGACY-UNLOCK-v1|${vaultId}|${challengeId}|${nonceB64}|${powNonce}`;
  return crypto.createHmac('sha256', verifierHashHex).update(msg, 'utf-8').digest('hex');
}

function verifyUnlockOrAdminProof(
  vault: StoredVaultEnvelope,
  ch: ChallengeRecord,
  body: {
    challengeId?: string;
    powNonce?: string;
    authSignatureB64?: string;
    legacyChallengeProofHex?: string;
    authProofHex?: string;
  }
): 'ok' | 'duress' | 'invalid' {
  const powNonce = typeof body.powNonce === 'string' ? body.powNonce : '';

  if (vault.authPublicKeyB64 && isValidBase64ExactLength(vault.authPublicKeyB64, ML_DSA_87_PUBLIC_KEY_BYTES)) {
    if (!body.authSignatureB64 || !isValidBase64ExactLength(body.authSignatureB64, ML_DSA_87_SIGNATURE_BYTES)) {
      return 'invalid';
    }
    const msg = `COFRE-UNLOCK-v2|${vault.id}|${ch.id}|${ch.nonceB64}|${powNonce}`;
    const msgBytes = new TextEncoder().encode(msg);
    const sigBytes = new Uint8Array(Buffer.from(body.authSignatureB64, 'base64'));

    if (
      vault.duressPublicKeyB64 &&
      isValidBase64ExactLength(vault.duressPublicKeyB64, ML_DSA_87_PUBLIC_KEY_BYTES)
    ) {
      const duressPub = new Uint8Array(Buffer.from(vault.duressPublicKeyB64, 'base64'));
      if (ml_dsa87.verify(sigBytes, msgBytes, duressPub)) {
        return 'duress';
      }
    }

    const authPub = new Uint8Array(Buffer.from(vault.authPublicKeyB64, 'base64'));
    return ml_dsa87.verify(sigBytes, msgBytes, authPub) ? 'ok' : 'invalid';
  }

  // Fallback HMAC vinculado ao desafio para cofres legados (v1) sem transmitir segredo estático
  if (vault.authVerifierHash && body.legacyChallengeProofHex && HEX_64_PATTERN.test(body.legacyChallengeProofHex)) {
    if (vault.duressVerifierHash) {
      const expectedDuress = computeLegacyHmacProofServer(
        vault.duressVerifierHash,
        vault.id,
        ch.id,
        ch.nonceB64,
        powNonce
      );
      if (timingSafeHexEqual(body.legacyChallengeProofHex, expectedDuress)) {
        return 'duress';
      }
    }
    const expectedOk = computeLegacyHmacProofServer(
      vault.authVerifierHash,
      vault.id,
      ch.id,
      ch.nonceB64,
      powNonce
    );
    return timingSafeHexEqual(body.legacyChallengeProofHex, expectedOk) ? 'ok' : 'invalid';
  }

  return 'invalid';
}

function consumeSingleUseChallengeForVault(
  req: Request,
  vault: StoredVaultEnvelope,
  challengeId: unknown,
  powNonce: unknown,
  res: Response
): ChallengeRecord | null {
  if (typeof challengeId !== 'string' || !/^[0-9a-f]{32}$/.test(challengeId)) {
    securityMetrics.validationRejections += 1;
    res.status(400).json({ error: 'Desafio criptográfico obrigatório e deve estar no formato válido.' });
    return null;
  }

  if (usedChallengeIds.has(challengeId)) {
    securityMetrics.replayAttemptsBlocked += 1;
    recordProgressiveAuthFailure(req, vault.id);
    if (isIntrusionAutoDestroyEnabled(vault)) {
      wipeVaultCompletelyFromDisk(vault.id);
      res.status(410).json({
        destroyedByDefense: true,
        intrusionDetected: true,
        error: 'Ataque de repetição criptográfica detectado. Todos os arquivos foram apagados imediatamente sem rastros.',
      });
      return null;
    }
    res.status(401).json({ error: 'Desafio já utilizado (tentativa de replay bloqueada).' });
    return null;
  }

  const ch = challenges.get(challengeId);
  challenges.delete(challengeId);
  if (ch) {
    usedChallengeIds.set(challengeId, Date.now());
  }

  if (!ch || ch.vaultId !== vault.id || ch.expiresAt < Date.now()) {
    recordProgressiveAuthFailure(req, vault.id);
    if (ch && ch.vaultId !== vault.id && isIntrusionAutoDestroyEnabled(vault)) {
      wipeVaultCompletelyFromDisk(vault.id);
      res.status(410).json({
        destroyedByDefense: true,
        intrusionDetected: true,
        error: 'Violação de desafio entre cofres detectada. Dados destruídos sem rastros.',
      });
      return null;
    }
    res.status(401).json({ error: 'Desafio expirado ou inválido. Tente novamente.' });
    return null;
  }

  if (!verifyProofOfWorkServer(ch.nonceB64, typeof powNonce === 'string' ? powNonce : undefined, ch.powDifficulty)) {
    recordProgressiveAuthFailure(req, vault.id);
    if (isIntrusionAutoDestroyEnabled(vault)) {
      wipeVaultCompletelyFromDisk(vault.id);
      res.status(410).json({
        destroyedByDefense: true,
        intrusionDetected: true,
        error: 'Falha ou adulteração de Proof-of-Work detectada. Cofre destruído sem rastros.',
      });
      return null;
    }
    res.status(401).json({ error: 'Prova computacional Proof-of-Work inválida.' });
    return null;
  }

  return ch;
}

function createAuthRateLimiter(maxRequests: number, windowMs: number, scopeKey?: (req: Request) => string) {
  return (req: Request, res: Response, next: NextFunction): void => {
    const ip = getClientIp(req);
    const key = scopeKey ? `${ip}:${scopeKey(req)}` : `${ip}:${req.path}`;
    const now = Date.now();
    const history = (rateLimitBuckets.get(key) ?? []).filter((ts) => now - ts < windowMs);
    if (history.length >= maxRequests) {
      securityMetrics.rateLimitBlockedCount += 1;
      const retryAfterSec = Math.max(1, Math.ceil((windowMs - (now - history[0])) / 1000));
      res.setHeader('Retry-After', String(retryAfterSec));
      res.status(429).json({
        error: 'Muitas tentativas em curto intervalo. Aguarde antes de tentar novamente.',
        retryAfterSec,
      });
      return;
    }
    history.push(now);
    rateLimitBuckets.set(key, history);
    next();
  };
}

function cleanupStaleSecurityMaps(): void {
  const now = Date.now();
  for (const [tok, rec] of sessions.entries()) {
    if (rec.expiresAt < now) sessions.delete(tok);
  }
  for (const [cid, ch] of challenges.entries()) {
    if (ch.expiresAt < now) challenges.delete(cid);
  }
  for (const [cid, ts] of usedChallengeIds.entries()) {
    if (now - ts > USED_CHALLENGE_TTL_MS) usedChallengeIds.delete(cid);
  }
  for (const [k, list] of rateLimitBuckets.entries()) {
    const filtered = list.filter((ts) => now - ts < 5 * 60_000);
    if (filtered.length === 0) rateLimitBuckets.delete(k);
    else rateLimitBuckets.set(k, filtered);
  }
  for (const [k, st] of authLockoutMap.entries()) {
    if (st.lockedUntil < now && now - st.lastFailureAt > 30 * 60_000) authLockoutMap.delete(k);
  }
  for (const [k, list] of fileReadBurstMap.entries()) {
    const filtered = list.filter((ts) => now - ts < 60_000);
    if (filtered.length === 0) fileReadBurstMap.delete(k);
    else fileReadBurstMap.set(k, filtered);
  }
  for (const [k, sess] of chunkUploadSessions.entries()) {
    if (now - sess.createdAt > 60 * 60_000) chunkUploadSessions.delete(k);
  }
}

function issueSession(vaultId: string): string {
  const token = crypto.randomBytes(32).toString('hex');
  sessions.set(token, {
    token,
    vaultId,
    expiresAt: Date.now() + SESSION_TTL_MS,
  });
  return token;
}

function hasActiveVaultSession(vaultId: string): boolean {
  const now = Date.now();
  for (const [tok, rec] of sessions.entries()) {
    if (rec.expiresAt < now) {
      sessions.delete(tok);
      continue;
    }
    if (rec.vaultId === vaultId) {
      return true;
    }
  }
  return false;
}

function recordInvalidSessionProbeAndMaybeWipe(
  vaultId: string | undefined,
  immediate: boolean,
  res: Response
): boolean {
  if (!vaultId || !SAFE_ID_RE.test(vaultId)) return false;
  try {
    const vault = readVault(vaultId);
    if (!isIntrusionAutoDestroyEnabled(vault)) return false;
    const count = (invalidSessionProbeCounts.get(vaultId) ?? 0) + 1;
    invalidSessionProbeCounts.set(vaultId, count);
    if (immediate || count >= 3) {
      wipeVaultCompletelyFromDisk(vaultId);
      res.status(410).json({
        destroyedByDefense: true,
        intrusionDetected: true,
        error:
          'Tentativa de invasão ou violação de sessão detectada. Todos os arquivos e chaves foram apagados imediatamente sem rastros.',
      });
      return true;
    }
  } catch {
    // cofre não existe
  }
  return false;
}

function requireVaultSession(req: Request, res: Response, next: NextFunction): void {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    if (recordInvalidSessionProbeAndMaybeWipe(req.params.id, false, res)) return;
    res.status(401).json({ error: 'Token de sessão ausente.' });
    return;
  }
  const token = authHeader.slice('Bearer '.length).trim();
  const record = sessions.get(token);
  if (!record || record.expiresAt < Date.now()) {
    sessions.delete(token);
    if (recordInvalidSessionProbeAndMaybeWipe(req.params.id, false, res)) return;
    res.status(401).json({ error: 'Sessão expirada ou inválida.' });
    return;
  }
  if (record.vaultId !== req.params.id) {
    if (recordInvalidSessionProbeAndMaybeWipe(req.params.id, true, res)) return;
    res.status(403).json({ error: 'Token não autorizado para este cofre.' });
    return;
  }
  invalidSessionProbeCounts.delete(req.params.id);
  next();
}

function countVaultFiles(vaultId: string): number {
  const dir = getVaultDir(vaultId);
  let count = 0;
  const opaqueDir = resolveSafePath(dir, 'd');
  if (fs.existsSync(opaqueDir)) {
    count += fs
      .readdirSync(opaqueDir)
      .filter((f) => f.endsWith('.qbin') && !f.startsWith('c_') && !f.startsWith('chk_')).length;
  }
  const legacyDir = resolveSafePath(dir, 'files');
  if (fs.existsSync(legacyDir)) {
    count += fs.readdirSync(legacyDir).filter((f) => f.endsWith('.json')).length;
  }
  return count;
}

function appendServerAuditEvent(
  vault: StoredVaultEnvelope,
  action: string,
  actor: string,
  details: string
): void {
  const tip = getAuditChainTip(vault);
  const prevHash = tip.entryHash;
  const seq = tip.seq + 1;
  const timestamp = new Date().toISOString();
  const payload = JSON.stringify({ seq, timestamp, action, actor, details, prevHash });
  const entryHash = sha256HexServer(payload);

  const entry: StoredAuditEntry = {
    id: `aud-${seq}-${entryHash.slice(0, 8)}`,
    seq,
    timestamp,
    action,
    actor,
    details,
    prevHash,
    entryHash,
    signatureB64: 'SYSTEM_EVENT',
  };

  if (vault.kemPublicKeyB64 && vault.kemPublicKeyB64 !== 'DESTROYED' && !vault.destroyed) {
    vault.sealedAuditEntries = Array.isArray(vault.sealedAuditEntries)
      ? vault.sealedAuditEntries
      : [];
    vault.sealedAuditEntries.push(
      sealJsonServerPqc(entry, vault.kemPublicKeyB64, 'COFRE-AUDIT-v2')
    );
    vault.auditLog = [];
  } else {
    vault.auditLog = Array.isArray(vault.auditLog) ? vault.auditLog : [];
    vault.auditLog.push(entry);
  }
  vault.auditChainTip = { seq, entryHash };
}

function readZeroTraceFile<T>(vaultId: string, filename: string, fallback: T): T {
  const dir = getVaultDir(vaultId);
  const sealedName = filename.endsWith('.json') ? filename.replace(/\.json$/, '.qbin') : filename;
  const sealedPath = resolveSafePath(dir, sealedName);
  if (fs.existsSync(sealedPath)) {
    return JSON.parse(fs.readFileSync(sealedPath, 'utf-8')) as T;
  }
  const legacyPath = resolveSafePath(dir, filename);
  if (fs.existsSync(legacyPath)) {
    return JSON.parse(fs.readFileSync(legacyPath, 'utf-8')) as T;
  }
  return fallback;
}

function writeZeroTraceFile<T>(vaultId: string, filename: string, data: T): void {
  const dir = getVaultDir(vaultId);
  const sealedName = filename.endsWith('.json') ? filename.replace(/\.json$/, '.qbin') : filename;
  const filePath = resolveSafePath(dir, sealedName);
  atomicWriteFileSync(filePath, JSON.stringify(data, null, 2));
  const legacyPath = resolveSafePath(dir, filename);
  if (legacyPath !== filePath && fs.existsSync(legacyPath)) {
    fs.unlinkSync(legacyPath);
  }
}

function cryptographicPurgeFileOnDisk(filePath: string): void {
  if (!fs.existsSync(filePath)) return;
  try {
    const raw = JSON.parse(fs.readFileSync(filePath, 'utf-8')) as Record<string, unknown>;
    if (isFolderPqcContainerServer(raw)) {
      raw.outerEnvelope = { algorithm: 'PURGED', ivB64: '0000', ciphertextB64: '0000' };
      raw.layers = [];
    } else {
      raw.encapsulatedKeyB64 = 'PURGED';
      raw.wrappedDek = { algorithm: 'PURGED', ivB64: '0000', ciphertextB64: '0000' };
      raw.signatureB64 = 'PURGED';
    }
    fs.writeFileSync(filePath, JSON.stringify(raw), 'utf-8');
  } catch {
    // Se não for JSON válido, apenas segue para remoção
  }
  fs.unlinkSync(filePath);
}

function getDefaultDefensePolicy(nowIso: string) {
  return {
    autoDestroyOnMaxAttempts: true,
    maxFailedAttempts: 3,
    failedAttempts: 0,
    inactivityDaysLimit: 0,
    lockedInactivityHoursLimit: 24,
    lockedAt: null as string | null,
    autoDestroyOnIntrusion: true,
    lastSuccessfulUnlockAt: nowIso,
    reactiveLayeringEnabled: true,
    reactiveLayersAdded: 0,
    maxReactiveLayers: 32,
    wipeWholeVaultOnTrigger: true,
  };
}

function isIntrusionAutoDestroyEnabled(vault: StoredVaultEnvelope): boolean {
  return vault.defensePolicy?.autoDestroyOnIntrusion !== false;
}

function computeVaultLockTimerInfo(vault: StoredVaultEnvelope) {
  const policy = vault.defensePolicy ?? getDefaultDefensePolicy(vault.createdAt);
  const hoursLimit =
    typeof policy.lockedInactivityHoursLimit === 'number'
      ? policy.lockedInactivityHoursLimit
      : policy.inactivityDaysLimit && policy.inactivityDaysLimit > 0
      ? policy.inactivityDaysLimit * 24
      : 24;
  const maxFailedAttempts =
    typeof policy.maxFailedAttempts === 'number' ? policy.maxFailedAttempts : 3;
  const isLocked = Boolean(policy.lockedAt) || !hasActiveVaultSession(vault.id);
  const effectiveLockedAt = isLocked
    ? policy.lockedAt || policy.lastSuccessfulUnlockAt || vault.updatedAt || vault.createdAt
    : null;

  let expiresAt: string | null = null;
  let remainingMs: number | null = null;
  if (isLocked && hoursLimit > 0 && effectiveLockedAt) {
    const startMs = Date.parse(effectiveLockedAt);
    if (!Number.isNaN(startMs)) {
      const expMs = startMs + hoursLimit * 60 * 60 * 1000;
      expiresAt = new Date(expMs).toISOString();
      remainingMs = Math.max(0, expMs - Date.now());
    }
  }

  return {
    isLocked,
    lockedAt: effectiveLockedAt,
    inactivityHoursLimit: hoursLimit,
    maxFailedAttempts,
    failedAttempts: policy.failedAttempts ?? 0,
    autoDestroyOnMaxAttempts: policy.autoDestroyOnMaxAttempts ?? true,
    autoDestroyOnIntrusion: policy.autoDestroyOnIntrusion !== false,
    expiresAt,
    remainingMs,
  };
}

function encryptAes256GcmServer(
  plaintext: Buffer,
  key: Buffer,
  aadText?: string
): { algorithm: 'AES-256-GCM'; ivB64: string; ciphertextB64: string; aadText?: string } {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  if (aadText) {
    cipher.setAAD(Buffer.from(aadText, 'utf-8'));
  }
  const encrypted = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const tag = cipher.getAuthTag();
  return {
    algorithm: 'AES-256-GCM',
    ivB64: iv.toString('base64'),
    ciphertextB64: Buffer.concat([encrypted, tag]).toString('base64'),
    ...(aadText ? { aadText } : {}),
  };
}

function wrapEnvelopeServerPqcLayer(
  innerEnvelope: Record<string, unknown>,
  kemPubBytes: Uint8Array,
  layerIndex: number,
  triggerReason: string
): {
  outerEnvelope: Record<string, unknown>;
  layer: Record<string, unknown>;
} {
  const layerKey = crypto.randomBytes(32);
  const serialized = Buffer.from(JSON.stringify(innerEnvelope), 'utf-8');
  const aadText = `COFRE-PQC-LAYER:${layerIndex}`;
  const outerEnvelope = encryptAes256GcmServer(serialized, layerKey, aadText);

  const { cipherText, sharedSecret } = ml_kem1024.encapsulate(kemPubBytes);
  const wrappedLayerKey = encryptAes256GcmServer(
    layerKey,
    Buffer.from(sharedSecret),
    `COFRE-LAYER-KEY:${layerIndex}`
  );

  layerKey.fill(0);
  sharedSecret.fill(0);

  return {
    outerEnvelope,
    layer: {
      layerIndex,
      algorithm: 'ML-KEM-1024+AES-256-GCM',
      encapsulatedKeyB64: Buffer.from(cipherText).toString('base64'),
      wrappedLayerKey,
      ivB64: outerEnvelope.ivB64,
      aadText,
      addedAt: new Date().toISOString(),
      triggerReason,
    },
  };
}

/**
 * Defesa Hidra Criptográfica: adiciona +2 camadas pós-quânticas reais (ML-KEM-1024 + AES-256-GCM)
 * sobre o catálogo de metadados e sobre cada arquivo armazenado na pasta cifrada.
 */
function applyHydraDoubleLayer(vault: StoredVaultEnvelope, triggerReason: string): number {
  const policy = vault.defensePolicy ?? getDefaultDefensePolicy(vault.createdAt);
  vault.defensePolicy = policy;

  const currentMetaLayers = Array.isArray(vault.metadataOnionLayers)
    ? vault.metadataOnionLayers
    : [];
  if (currentMetaLayers.length >= policy.maxReactiveLayers) {
    return 0;
  }

  const kemPubBytes = new Uint8Array(Buffer.from(vault.kemPublicKeyB64, 'base64'));
  let metaEnvelope = vault.encryptedMetadata;
  let nextIdx = currentMetaLayers.length + 1;

  for (let step = 0; step < 2; step++) {
    const wrapped = wrapEnvelopeServerPqcLayer(metaEnvelope, kemPubBytes, nextIdx, triggerReason);
    metaEnvelope = wrapped.outerEnvelope;
    currentMetaLayers.push(wrapped.layer);
    nextIdx += 1;
  }
  vault.encryptedMetadata = metaEnvelope;
  vault.metadataOnionLayers = currentMetaLayers;

  const baseDir = getVaultDir(vault.id);
  for (const sub of ['d', 'files']) {
    const filesDir = resolveSafePath(baseDir, sub);
    if (!fs.existsSync(filesDir)) continue;
    for (const fname of fs.readdirSync(filesDir)) {
      if (fname.startsWith('c_') || fname.startsWith('chk_')) continue;
      if (!fname.endsWith('.qbin') && !fname.endsWith('.json')) continue;
      const fp = resolveSafePath(filesDir, fname);
      const fileObj = JSON.parse(fs.readFileSync(fp, 'utf-8')) as Record<string, unknown>;

      if (isFolderPqcContainerServer(fileObj)) {
        if (fileObj.layers.length >= policy.maxReactiveLayers + 1) continue;
        let containerEnv = fileObj.outerEnvelope;
        let cIdx = fileObj.layers.length + 1;
        for (let step = 0; step < 2; step++) {
          const w = wrapEnvelopeServerPqcLayer(containerEnv, kemPubBytes, cIdx, triggerReason);
          containerEnv = w.outerEnvelope;
          fileObj.layers.push(w.layer);
          cIdx += 1;
        }
        fileObj.outerEnvelope = containerEnv;
        atomicWriteFileSync(fp, JSON.stringify(fileObj, null, 2));
        continue;
      }

      const fileLayers = Array.isArray(fileObj.onionLayers)
        ? (fileObj.onionLayers as Array<Record<string, unknown>>)
        : [];
      if (fileLayers.length >= policy.maxReactiveLayers) continue;

      let cipherEnv = fileObj.ciphertextEnvelope as Record<string, unknown>;
      let fIdx = fileLayers.length + 1;
      for (let step = 0; step < 2; step++) {
        const w = wrapEnvelopeServerPqcLayer(cipherEnv, kemPubBytes, fIdx, triggerReason);
        cipherEnv = w.outerEnvelope;
        fileLayers.push(w.layer);
        fIdx += 1;
      }
      fileObj.ciphertextEnvelope = cipherEnv;
      fileObj.onionLayers = fileLayers;
      atomicWriteFileSync(fp, JSON.stringify(fileObj, null, 2));
    }
  }

  policy.reactiveLayersAdded = (policy.reactiveLayersAdded ?? 0) + 2;
  return 2;
}

function shredFileZeroTrace(filePath: string): void {
  if (!fs.existsSync(filePath)) return;
  try {
    const stat = fs.statSync(filePath);
    if (stat.isFile()) {
      const len = Math.max(128, Math.min(stat.size, 1024 * 1024));
      fs.writeFileSync(filePath, crypto.randomBytes(len));
      fs.unlinkSync(filePath);
    }
  } catch {
    try {
      fs.unlinkSync(filePath);
    } catch {
      // ignora
    }
  }
}

function shredDirectoryRecursively(targetDir: string): number {
  if (!fs.existsSync(targetDir)) return 0;
  let removed = 0;
  for (const entry of fs.readdirSync(targetDir, { withFileTypes: true })) {
    const full = path.join(targetDir, entry.name);
    if (entry.isDirectory()) {
      removed += shredDirectoryRecursively(full);
    } else if (entry.isFile()) {
      if (entry.name.endsWith('.qbin') || entry.name.endsWith('.json')) {
        cryptographicPurgeFileOnDisk(full);
      } else {
        shredFileZeroTrace(full);
      }
      removed += 1;
    }
  }
  return removed;
}

/**
 * Remoção total sem vestígios do cofre no armazenamento do servidor.
 */
function wipeVaultCompletelyFromDisk(vaultId: string): number {
  const dir = getVaultDir(vaultId);
  const removed = shredDirectoryRecursively(dir);
  if (fs.existsSync(dir)) {
    fs.rmSync(dir, { recursive: true, force: true });
  }
  for (const [tok, rec] of sessions.entries()) {
    if (rec.vaultId === vaultId) sessions.delete(tok);
  }
  for (const [cid, ch] of challenges.entries()) {
    if (ch.vaultId === vaultId) challenges.delete(cid);
  }
  challengeFloodMap.delete(vaultId);
  invalidSessionProbeCounts.delete(vaultId);
  vaultSecurityAlerts.delete(vaultId);
  vaultLastScanMap.delete(vaultId);
  for (const key of authLockoutMap.keys()) {
    if (key.endsWith(`:${vaultId}`)) authLockoutMap.delete(key);
  }
  for (const [k, s] of chunkUploadSessions.entries()) {
    if (s.vaultId === vaultId) chunkUploadSessions.delete(k);
  }
  return removed + 1;
}

function isDeadManExpired(vault: StoredVaultEnvelope): boolean {
  const timer = computeVaultLockTimerInfo(vault);
  if (timer.isLocked && timer.inactivityHoursLimit > 0 && timer.remainingMs !== null && timer.remainingMs <= 0) {
    return true;
  }
  const policy = vault.defensePolicy;
  if (policy && policy.inactivityDaysLimit && policy.inactivityDaysLimit > 0) {
    const lastMs = Date.parse(policy.lastSuccessfulUnlockAt || vault.updatedAt || vault.createdAt);
    if (!Number.isNaN(lastMs) && Date.now() - lastMs > policy.inactivityDaysLimit * 24 * 60 * 60 * 1000) {
      return true;
    }
  }
  return false;
}

function sweepExpiredVaults(): number {
  if (!fs.existsSync(VAULT_ROOT)) return 0;
  let wiped = 0;
  for (const entry of fs.readdirSync(VAULT_ROOT, { withFileTypes: true })) {
    if (!entry.isDirectory()) continue;
    if (!/^v_[0-9a-f]{24}$/.test(entry.name) && !SAFE_ID_RE.test(entry.name)) continue;
    const dirPath = resolveSafePath(VAULT_ROOT, entry.name);
    const sealedFile = resolveSafePath(dirPath, 'meta.qenv');
    const legacyFile = resolveSafePath(dirPath, 'vault.json');
    const vaultFile = fs.existsSync(sealedFile)
      ? sealedFile
      : fs.existsSync(legacyFile)
      ? legacyFile
      : null;
    if (!vaultFile) continue;
    try {
      const v = JSON.parse(fs.readFileSync(vaultFile, 'utf-8')) as StoredVaultEnvelope;
      if (v.destroyed || isDeadManExpired(v)) {
        wipeVaultCompletelyFromDisk(v.id);
        wiped += 1;
      }
    } catch {
      // mantém se leitura concorrente transitória
    }
  }
  return wiped;
}

function inspectHostStorageDevices() {
  const processUid = typeof process.getuid === 'function' ? process.getuid() : null;
  const isPrivilegedAdmin = processUid === 0;

  const nvmeCliAvailable =
    fs.existsSync('/usr/sbin/nvme') || fs.existsSync('/usr/bin/nvme') || fs.existsSync('/sbin/nvme');
  const hdparmAvailable =
    fs.existsSync('/sbin/hdparm') || fs.existsSync('/usr/sbin/hdparm') || fs.existsSync('/usr/bin/hdparm');
  const lsblkAvailable = fs.existsSync('/bin/lsblk') || fs.existsSync('/usr/bin/lsblk');

  // Mapeia montagens ativas em /proc/mounts
  const mountMap = new Map<string, string[]>();
  if (fs.existsSync('/proc/mounts')) {
    const lines = fs.readFileSync('/proc/mounts', 'utf-8').split('\n');
    for (const line of lines) {
      const parts = line.split(' ');
      if (parts.length < 2) continue;
      const src = parts[0];
      const target = parts[1];
      if (!src.startsWith('/dev/')) continue;
      const baseDev = src.replace(/p?\d+$/, '');
      const list = mountMap.get(baseDev) ?? [];
      if (!list.includes(target)) list.push(target);
      mountMap.set(baseDev, list);
    }
  }

  const devices: Array<Record<string, unknown>> = [];
  if (fs.existsSync('/sys/block')) {
    const blockNames = fs.readdirSync('/sys/block');
    for (const name of blockNames) {
      if (/^(loop|ram|zram|dm-|nbd)/.test(name)) continue;
      const sysDir = path.join('/sys/block', name);
      let sectors = 0;
      let rotational = true;
      let model = 'Controladora Genérica';

      try {
        sectors = Number(fs.readFileSync(path.join(sysDir, 'size'), 'utf-8').trim()) || 0;
      } catch {
        // ignora
      }
      try {
        rotational = fs.readFileSync(path.join(sysDir, 'queue/rotational'), 'utf-8').trim() === '1';
      } catch {
        // ignora
      }
      try {
        model = fs.readFileSync(path.join(sysDir, 'device/model'), 'utf-8').trim() || model;
      } catch {
        // ignora
      }

      const devicePath = `/dev/${name}`;
      const mountPoints = mountMap.get(devicePath) ?? [];
      const isMounted = mountPoints.length > 0;
      const isSystemRoot = mountPoints.includes('/');
      const isVirtualModel = /virtual|qemu|google|persistent|vmware|vbox|xen|vd/i.test(model) || name.startsWith('vd') || name.startsWith('xvd');
      const isNvme = name.startsWith('nvme');

      const transport = isNvme
        ? 'NVMe'
        : isVirtualModel
        ? 'VirtIO/Virtual'
        : 'SATA/ATA';

      const mediaKind = isVirtualModel
        ? 'Virtual/Contêiner'
        : isNvme
        ? 'SSD/NVMe'
        : !rotational
        ? 'SSD/SATA'
        : 'HDD';

      const nonProvableReasons: string[] = [];
      if (isSystemRoot) nonProvableReasons.push('Unidade montada como sistema de arquivos raiz (/).');
      else if (isMounted) nonProvableReasons.push(`Unidade montada em ${mountPoints.join(', ')}.`);
      if (!isPrivilegedAdmin) nonProvableReasons.push(`Processo sem privilégio administrativo (UID ${processUid ?? 'desconhecido'}).`);
      if (isVirtualModel) nonProvableReasons.push('Dispositivo virtualizado/em nuvem não expõe comandos físicos NVMe/ATA Sanitize.');
      if (isNvme && !nvmeCliAvailable) nonProvableReasons.push('Utilitário nvme-cli ausente no sistema.');
      if (!isNvme && !isVirtualModel && !hdparmAvailable) nonProvableReasons.push('Utilitário hdparm ausente no sistema.');

      const capabilities = [
        {
          operation: 'CRYPTOGRAPHIC_ERASE',
          label: 'Exclusão Criptográfica (Chaves do Cofre)',
          nistCategory: 'Purge',
          supportStatus: 'SUPORTADO',
          reason: 'Suportado integralmente no nível do QUANTUM VAULT (destruição de DEKs AES-256-GCM e ML-KEM-1024).',
        },
        {
          operation: 'NVME_SANITIZE',
          label: 'NVMe Sanitize (Crypto/Block Erase)',
          nistCategory: 'Purge',
          supportStatus: !isNvme || isVirtualModel
            ? 'NAO_SUPORTADO_HARDWARE'
            : isMounted
            ? 'BLOQUEADO_UNIDADE_MONTADA'
            : !isPrivilegedAdmin
            ? 'REQUER_PRIVILEGIO_ADMIN'
            : !nvmeCliAvailable
            ? 'FERRAMENTA_AUSENTE'
            : 'SUPORTADO',
          reason: !isNvme || isVirtualModel
            ? 'Controladora não é NVMe físico exposto diretamente.'
            : isMounted
            ? 'Bloqueado enquanto a unidade estiver montada.'
            : !isPrivilegedAdmin
            ? 'Exige autorização root/CAP_SYS_ADMIN.'
            : !nvmeCliAvailable
            ? 'Requer pacote nvme-cli instalado.'
            : 'Elegível após confirmação administrativa explícita.',
        },
        {
          operation: 'ATA_SANITIZE',
          label: 'ATA Sanitize (Block/Crypto Scramble)',
          nistCategory: 'Purge',
          supportStatus: isNvme || isVirtualModel
            ? 'NAO_SUPORTADO_HARDWARE'
            : isMounted
            ? 'BLOQUEADO_UNIDADE_MONTADA'
            : !isPrivilegedAdmin
            ? 'REQUER_PRIVILEGIO_ADMIN'
            : !hdparmAvailable
            ? 'FERRAMENTA_AUSENTE'
            : 'SUPORTADO',
          reason: isNvme || isVirtualModel
            ? 'Aplicável apenas a dispositivos SATA/ATA físicos diretos.'
            : isMounted
            ? 'Bloqueado enquanto a unidade estiver montada.'
            : !isPrivilegedAdmin
            ? 'Exige autorização root.'
            : !hdparmAvailable
            ? 'Requer utilitário hdparm instalado.'
            : 'Elegível após verificação de congelamento ATA.',
        },
        {
          operation: 'ATA_SECURE_ERASE',
          label: 'ATA Secure Erase (Enhanced)',
          nistCategory: 'Purge',
          supportStatus: isNvme || isVirtualModel
            ? 'NAO_SUPORTADO_HARDWARE'
            : isMounted
            ? 'BLOQUEADO_UNIDADE_MONTADA'
            : !isPrivilegedAdmin
            ? 'REQUER_PRIVILEGIO_ADMIN'
            : !hdparmAvailable
            ? 'FERRAMENTA_AUSENTE'
            : 'SUPORTADO',
          reason: isNvme || isVirtualModel
            ? 'Aplicável apenas a controladoras SATA/ATA físicas.'
            : isMounted
            ? 'Bloqueado enquanto a unidade estiver montada.'
            : !isPrivilegedAdmin
            ? 'Exige autorização root.'
            : !hdparmAvailable
            ? 'Requer utilitário hdparm instalado.'
            : 'Elegível após verificação de Security Freeze Lock.',
        },
      ];

      devices.push({
        id: name,
        devicePath,
        model,
        transport,
        mediaKind,
        sizeBytes: sectors * 512,
        rotational,
        isMounted,
        mountPoints,
        isSystemRoot,
        remappedBlocksRisk:
          'Blocos remapeados, over-provisioning e áreas HPA/DCO ficam fora do alcance de sobrescritas de usuário; apenas Cryptographic Erase ou Sanitize de firmware alcançam essas regiões.',
        capabilities,
        canProveSanitization: nonProvableReasons.length === 0,
        nonProvableReasons,
      });
    }
  }

  return {
    inspectedAt: new Date().toISOString(),
    platform: `${os.platform()} ${os.release()} (${os.arch()})`,
    isPrivilegedAdmin,
    processUid,
    tools: {
      nvmeCliAvailable,
      hdparmAvailable,
      lsblkAvailable,
    },
    devices,
  };
}

function getDirectorySizeBytes(dirPath: string): number {
  if (!fs.existsSync(dirPath)) return 0;
  let total = 0;
  for (const entry of fs.readdirSync(dirPath, { withFileTypes: true })) {
    const full = path.join(dirPath, entry.name);
    if (entry.isDirectory()) {
      total += getDirectorySizeBytes(full);
    } else if (entry.isFile()) {
      try {
        total += fs.statSync(full).size;
      } catch {
        // ignora arquivos removidos concorrentemente
      }
    }
  }
  return total;
}

function getInstallationStorageStats(vaultId?: string) {
  const stat = fs.statfsSync(VAULT_ROOT);
  const bsize = Number(stat.bsize);
  const totalBytes = bsize * Number(stat.blocks);
  const freeBytes = bsize * Number(stat.bfree);
  const availableBytes = bsize * Number(stat.bavail);
  const systemUsedBytes = Math.max(0, totalBytes - freeBytes);

  let mountPoint = path.parse(VAULT_ROOT).root || '/';
  let filesystemType = os.platform() === 'win32' ? 'NTFS' : 'POSIX';
  let mountSource = '';

  if (fs.existsSync('/proc/mounts')) {
    const lines = fs.readFileSync('/proc/mounts', 'utf-8').split('\n');
    let bestLen = -1;
    for (const line of lines) {
      const parts = line.split(' ');
      if (parts.length < 3) continue;
      const [src, target, fsType] = parts;
      if (
        VAULT_ROOT === target ||
        (target === '/' && bestLen < 1) ||
        (target !== '/' && VAULT_ROOT.startsWith(`${target}/`))
      ) {
        if (target.length > bestLen) {
          bestLen = target.length;
          mountPoint = target;
          filesystemType = fsType;
          mountSource = src;
        }
      }
    }
  }

  let mediaKind = `Volume do Sistema (${filesystemType})`;
  let deviceModel = filesystemType === 'overlay' ? 'Sistema de Arquivos Montado do Host' : `Unidade ${filesystemType}`;
  let devicePath = mountSource && mountSource !== 'none' ? mountSource : mountPoint;

  if (mountSource.startsWith('/dev/')) {
    const baseName = path.basename(mountSource).replace(/p?\d+$/, '');
    const sysDir = path.join('/sys/block', baseName);
    if (fs.existsSync(sysDir)) {
      let rotational = true;
      try {
        rotational = fs.readFileSync(path.join(sysDir, 'queue/rotational'), 'utf-8').trim() === '1';
      } catch {
        // ignora
      }
      try {
        const m = fs.readFileSync(path.join(sysDir, 'device/model'), 'utf-8').trim();
        if (m) deviceModel = m;
      } catch {
        // ignora
      }
      mediaKind = baseName.startsWith('nvme')
        ? 'SSD/NVMe'
        : !rotational
        ? 'SSD/SATA'
        : 'HDD';
      devicePath = `/dev/${baseName}`;
    }
  }

  const vaultDataTotalBytes = getDirectorySizeBytes(VAULT_ROOT);
  let currentVaultBytes = 0;
  let encryptedFilesBytes = 0;
  let encryptedSnapshotsBytes = 0;
  let encryptedFileCount = 0;
  let vaultRelativeDir: string | undefined;

  if (vaultId && SAFE_ID_RE.test(vaultId)) {
    const vDir = getVaultDir(vaultId);
    if (fs.existsSync(vDir)) {
      currentVaultBytes = getDirectorySizeBytes(vDir);
      encryptedFilesBytes =
        getDirectorySizeBytes(resolveSafePath(vDir, 'd')) +
        getDirectorySizeBytes(resolveSafePath(vDir, 'files'));
      encryptedSnapshotsBytes =
        getDirectorySizeBytes(resolveSafePath(vDir, 's')) +
        getDirectorySizeBytes(resolveSafePath(vDir, 'snapshots'));
      encryptedFileCount = countVaultFiles(vaultId);
      vaultRelativeDir = `vault_data/${path.basename(vDir)}/d`;
    }
  }

  return {
    inspectedAt: new Date().toISOString(),
    installPath: VAULT_ROOT,
    vaultRelativeDir,
    mountPoint,
    filesystemType,
    mediaKind,
    deviceModel,
    devicePath,
    totalBytes,
    freeBytes,
    availableBytes,
    systemUsedBytes,
    vaultDataTotalBytes,
    currentVaultBytes,
    encryptedFilesBytes,
    encryptedSnapshotsBytes,
    encryptedFileCount,
    folderEncryptionMode: 'ML-KEM-1024 + AES-256-GCM (Pasta Opaca .qbin/.qenv · Blocos 4 KiB)',
  };
}

function assertSufficientDriveSpace(bytesNeeded: number): void {
  const stat = fs.statfsSync(VAULT_ROOT);
  const availableBytes = Number(stat.bsize) * Number(stat.bavail);
  const safetyReserve = 16 * 1024 * 1024; // 16 MiB de reserva operacional
  if (bytesNeeded + safetyReserve > availableBytes) {
    const err = new Error(
      'Espaço livre insuficiente na unidade SSD/HD/NVMe onde o programa está instalado.'
    ) as Error & { status?: number };
    err.status = 507;
    throw err;
  }
}

function maybeHandleTamperIntrusion(
  vaultIdParam: string | undefined,
  res: Response,
  err: unknown
): boolean {
  const typed = err as Error & { isTamperIntrusion?: boolean };
  if (!typed?.isTamperIntrusion || !vaultIdParam || !SAFE_ID_RE.test(vaultIdParam)) {
    return false;
  }
  try {
    const vault = readVault(vaultIdParam);
    if (isIntrusionAutoDestroyEnabled(vault)) {
      wipeVaultCompletelyFromDisk(vault.id);
      res.status(410).json({
        destroyedByDefense: true,
        intrusionDetected: true,
        error: 'Adulteração criptográfica detectada. Cofre apagado imediatamente sem rastros.',
      });
      return true;
    }
  } catch {
    // ignora
  }
  return false;
}

async function startServer(): Promise<void> {
  cleanupOrphanTempFiles(VAULT_ROOT);
  const app = express();
  app.disable('x-powered-by');
  if (HTTPS_ENFORCED) {
    app.set('trust proxy', 1);
    app.use((req: Request, res: Response, next: NextFunction) => {
      res.setHeader('Strict-Transport-Security', 'max-age=63072000; includeSubDomains; preload');
      if (req.path === '/api/health') {
        next();
        return;
      }
      const host = (req.headers.host || '').split(':')[0];
      const isLoopback = host === '127.0.0.1' || host === 'localhost';
      const proto = req.headers['x-forwarded-proto'] || req.protocol;
      if (!isLoopback && proto !== 'https') {
        if (req.path.startsWith('/api/')) {
          res.status(426).json({ error: 'HTTPS obrigatório em produção.' });
          return;
        }
        res.redirect(308, `https://${req.headers.host}${req.originalUrl}`);
        return;
      }
      next();
    });
  }
  app.use((_req: Request, res: Response, next: NextFunction) => {
    const scriptEval = process.env.NODE_ENV !== 'production' ? " 'unsafe-eval'" : '';
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'no-referrer');
    res.setHeader(
      'Permissions-Policy',
      'geolocation=(), microphone=(), camera=(), usb=(), clipboard-read=(), display-capture=()'
    );
    res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
    res.setHeader(
      'Content-Security-Policy',
      `default-src 'self'; script-src 'self' 'unsafe-inline'${scriptEval}; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com data:; img-src 'self' blob: data:; connect-src 'self' ws: wss:; object-src 'none'; base-uri 'self'; form-action 'self'`
    );
    next();
  });
  app.use('/api', (_req: Request, res: Response, next: NextFunction) => {
    res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, private');
    res.setHeader('Pragma', 'no-cache');
    next();
  });
  app.use(express.json({ limit: '64mb' }));
  app.use('/api', (req: Request, res: Response, next: NextFunction) => {
    if (req.body && hasUnsafeProtoKeys(req.body)) {
      securityMetrics.validationRejections += 1;
      const match = req.path.match(/^\/vaults\/([^/]+)/);
      if (match && SAFE_ID_RE.test(match[1])) {
        try {
          const targetVault = readVault(match[1]);
          if (isIntrusionAutoDestroyEnabled(targetVault)) {
            wipeVaultCompletelyFromDisk(targetVault.id);
            res.status(410).json({
              destroyedByDefense: true,
              intrusionDetected: true,
              error:
                'Tentativa de invasão por manipulação de objeto detectada. Cofre apagado imediatamente sem rastros.',
            });
            return;
          }
        } catch {
          // ignora se cofre não existir
        }
      }
      res.status(400).json({ error: 'Payload rejeitado pela política de segurança.' });
      return;
    }
    next();
  });

  const challengeRateLimiter = createAuthRateLimiter(15, 60_000, (r) => `ch:${r.params.id || 'none'}`);
  const unlockRateLimiter = createAuthRateLimiter(8, 60_000, (r) => `ul:${r.params.id || 'none'}`);
  const importRateLimiter = createAuthRateLimiter(10, 60_000, () => 'import');
  const authRateLimiter = createAuthRateLimiter(20, 60_000, (r) => `auth:${r.params.id || 'none'}`);

  app.get('/api/health', (_req: Request, res: Response) => {
    res.json({ ok: true, timestamp: new Date().toISOString() });
  });

  app.get('/api/storage/status', (_req: Request, res: Response) => {
    try {
      sweepExpiredVaults();
      res.json(getInstallationStorageStats());
    } catch (err) {
      res.status(500).json({ error: (err as Error).message });
    }
  });

  app.get('/api/vaults/:id/storage', requireVaultSession, (req: Request, res: Response) => {
    try {
      res.json(getInstallationStorageStats(req.params.id));
    } catch (err) {
      res.status(500).json({ error: (err as Error).message });
    }
  });

  // Lista apenas resumos públicos dos cofres (zero segredos) e expurga expirados (24h bloqueado)
  app.get('/api/vaults', (_req: Request, res: Response) => {
    try {
      sweepExpiredVaults();
      const entries = fs.readdirSync(VAULT_ROOT, { withFileTypes: true });
      const summaries = [];
      for (const entry of entries) {
        if (!entry.isDirectory()) continue;
        if (!/^v_[0-9a-f]{24}$/.test(entry.name) && !SAFE_ID_RE.test(entry.name)) continue;

        const dirPath = resolveSafePath(VAULT_ROOT, entry.name);
        const sealedFile = resolveSafePath(dirPath, 'meta.qenv');
        const legacyFile = resolveSafePath(dirPath, 'vault.json');
        const vaultFile = fs.existsSync(sealedFile)
          ? sealedFile
          : fs.existsSync(legacyFile)
          ? legacyFile
          : null;
        if (!vaultFile) continue;

        const v = JSON.parse(fs.readFileSync(vaultFile, 'utf-8')) as StoredVaultEnvelope;
        if (v.destroyed) continue;
        if (isDeadManExpired(v)) {
          wipeVaultCompletelyFromDisk(v.id);
          continue;
        }
        const snapCount = Array.isArray(v.sealedSnapshots)
          ? v.sealedSnapshots.length
          : Array.isArray(v.snapshots)
          ? v.snapshots.length
          : 0;
        summaries.push({
          id: v.id,
          name: v.name,
          createdAt: v.createdAt,
          updatedAt: v.updatedAt,
          fileCount: countVaultFiles(v.id),
          snapshotCount: snapCount,
          kdfParams: v.kdfParams,
          kemPublicKeyFingerprint: v.kemPublicKeyFingerprint,
          dsaPublicKeyFingerprint: v.dsaPublicKeyFingerprint,
          keyVersion: v.keyVersion,
          diskUsedBytes: getDirectorySizeBytes(dirPath),
          lockTimer: computeVaultLockTimerInfo(v),
        });
      }
      summaries.sort((a, b) => b.updatedAt.localeCompare(a.updatedAt));
      res.json({ vaults: summaries });
    } catch (err) {
      res.status(500).json({ error: (err as Error).message });
    }
  });

  // Cria novo cofre cifrado no servidor
  app.post('/api/vaults', (req: Request, res: Response) => {
    try {
      const body = req.body as {
        envelope?: StoredVaultEnvelope;
      };
      if (!body?.envelope) {
        res.status(400).json({ error: 'Envelope do cofre obrigatório.' });
        return;
      }
      const env = body.envelope;
      const schemaCheck = validateNewVaultEnvelopeSchema(env);
      if (!schemaCheck.valid) {
        securityMetrics.validationRejections += 1;
        res.status(400).json({ error: schemaCheck.reason || 'Envelope do cofre inválido.' });
        return;
      }
      const safeId = assertSafeId(env.id, 'cofre');
      if (fs.existsSync(getVaultFile(safeId))) {
        res.status(409).json({ error: 'Já existe um cofre com este identificador.' });
        return;
      }
      if (!isValidKdfParamsServer(env.kdfParams)) {
        securityMetrics.validationRejections += 1;
        res.status(400).json({ error: 'Parâmetros Argon2id fora dos limites criptográficos seguros.' });
        return;
      }

      const initialEntries = Array.isArray(env.auditLog) ? env.auditLog : [];
      env.auditLog = [];
      for (const entry of initialEntries) {
        verifyAndAppendClientAuditEntry(env, entry);
      }

      const basePolicy = getDefaultDefensePolicy(env.createdAt || new Date().toISOString());
      env.defensePolicy = {
        ...basePolicy,
        ...(env.defensePolicy ?? {}),
        maxFailedAttempts: Math.max(1, Math.min(10, Math.floor(env.defensePolicy?.maxFailedAttempts ?? 3))),
        lockedInactivityHoursLimit: Math.max(0, Math.min(720, Math.floor(env.defensePolicy?.lockedInactivityHoursLimit ?? 24))),
        lockedAt: null,
        autoDestroyOnIntrusion: env.defensePolicy?.autoDestroyOnIntrusion ?? true,
      };
      env.revision = 0;

      writeVault(env);
      const sessionToken = issueSession(safeId);
      res.status(201).json({ sessionToken, envelope: sanitizeVaultForClient(env) });
    } catch (err) {
      res.status(400).json({ error: (err as Error).message });
    }
  });

  // Importa um backup .cofre após validar assinatura ML-DSA-87 no servidor
  app.post('/api/vaults/import', importRateLimiter, (req: Request, res: Response) => {
    try {
      const body = req.body as {
        bundle?: {
          format: string;
          exportedAt: string;
          vaultEnvelope: StoredVaultEnvelope;
          files: Array<Record<string, unknown> & { fileId: string }>;
          bundleSha256: string;
          bundleSignatureB64: string;
        };
      };
      const bundle = body?.bundle;
      if (!bundle || bundle.format !== 'COFRE-DIGITAL-BACKUP-v1' || !bundle.vaultEnvelope) {
        res.status(400).json({ error: 'Formato de backup .cofre inválido.' });
        return;
      }

      const canonical = JSON.stringify({
        format: 'COFRE-DIGITAL-BACKUP-v1',
        exportedAt: bundle.exportedAt,
        vaultEnvelope: bundle.vaultEnvelope,
        files: bundle.files,
      });
      const recomputedHash = sha256HexServer(canonical);
      if (recomputedHash !== bundle.bundleSha256) {
        res.status(400).json({ error: 'Hash SHA-256 do backup não confere.' });
        return;
      }

      const dsaPub = new Uint8Array(Buffer.from(bundle.vaultEnvelope.dsaPublicKeyB64, 'base64'));
      const sigBytes = new Uint8Array(Buffer.from(bundle.bundleSignatureB64, 'base64'));
      const msgBytes = new TextEncoder().encode(bundle.bundleSha256);
      const sigValid = ml_dsa87.verify(sigBytes, msgBytes, dsaPub);
      if (!sigValid) {
        res.status(400).json({ error: 'Assinatura pós-quântica ML-DSA-87 do backup inválida.' });
        return;
      }

      const targetId = assertSafeId(bundle.vaultEnvelope.id, 'cofre');
      const existing = fs.existsSync(getVaultFile(targetId));
      if (existing) {
        res.status(409).json({
          error: 'Já existe um cofre com este ID no servidor. Exclua-o antes de restaurar ou use o cofre existente.',
        });
        return;
      }

      const nowIso = new Date().toISOString();
      const basePolicy = getDefaultDefensePolicy(nowIso);
      const restoredEnvelope: StoredVaultEnvelope = {
        ...bundle.vaultEnvelope,
        updatedAt: nowIso,
        defensePolicy: {
          ...basePolicy,
          ...(bundle.vaultEnvelope.defensePolicy ?? {}),
          lockedInactivityHoursLimit:
            bundle.vaultEnvelope.defensePolicy?.lockedInactivityHoursLimit ?? 24,
          lockedAt: nowIso,
          autoDestroyOnIntrusion:
            bundle.vaultEnvelope.defensePolicy?.autoDestroyOnIntrusion ?? true,
        },
        sealedSnapshots: [],
        snapshots: [],
      };
      // Sela eventuais registros legados de auditoria com ML-KEM-1024 antes de gravar no disco
      const legacyAudit = Array.isArray(restoredEnvelope.auditLog) ? restoredEnvelope.auditLog : [];
      if (legacyAudit.length > 0) {
        const sealedEntries = Array.isArray(restoredEnvelope.sealedAuditEntries)
          ? restoredEnvelope.sealedAuditEntries
          : [];
        for (const entry of legacyAudit) {
          sealedEntries.push(
            sealJsonServerPqc(entry, restoredEnvelope.kemPublicKeyB64, 'COFRE-AUDIT-v2')
          );
          restoredEnvelope.auditChainTip = { seq: entry.seq, entryHash: entry.entryHash };
        }
        restoredEnvelope.sealedAuditEntries = sealedEntries;
        restoredEnvelope.auditLog = [];
      }

      const estimatedBytes = Buffer.byteLength(JSON.stringify(bundle), 'utf-8');
      assertSufficientDriveSpace(estimatedBytes);

      appendServerAuditEvent(
        restoredEnvelope,
        'BACKUP_RESTAURADO',
        'Sistema (Backup)',
        `Cofre restaurado a partir de arquivo .cofre exportado em ${bundle.exportedAt} com ${bundle.files.length} arquivo(s).`
      );
      writeVault(restoredEnvelope);

      const filesDir = resolveSafePath(getVaultDir(targetId), 'd');
      fs.mkdirSync(filesDir, { recursive: true });
      for (const filePayload of bundle.files) {
        const fid = assertSafeId(filePayload.fileId, 'arquivo');
        const container = isFolderPqcContainerServer(filePayload)
          ? filePayload
          : sealJsonServerPqc(
              filePayload,
              restoredEnvelope.kemPublicKeyB64,
              'COFRE-FOLDER-ITEM-v2'
            );
        const filePath = resolveSafePath(filesDir, getOpaqueItemFileName(targetId, 'F', fid));
        atomicWriteFileSync(filePath, JSON.stringify(container, null, 2));
      }

      res.status(201).json({
        vaultId: targetId,
        name: restoredEnvelope.name,
        restoredFiles: bundle.files.length,
      });
    } catch (err) {
      const status = (err as { status?: number }).status || 400;
      res.status(status).json({ error: (err as Error).message });
    }
  });

  // Emite desafio criptográfico (nonce) + dificuldade PoW adaptativa e detecta flood de invasão
  app.post('/api/vaults/:id/challenge', challengeRateLimiter, (req: Request, res: Response) => {
    try {
      const vault = readVault(req.params.id);
      if (vault.destroyed) {
        res.status(410).json({ error: 'As chaves deste cofre foram destruídas permanentemente pelo Quantum Zero Trace.' });
        return;
      }
      if (isDeadManExpired(vault)) {
        wipeVaultCompletelyFromDisk(vault.id);
        res.status(410).json({
          destroyedByDefense: true,
          error: 'Temporizador de 24h bloqueado expirado. Todos os arquivos e chaves foram apagados sem deixar rastros.',
        });
        return;
      }
      if (checkProgressiveLockout(req, vault.id, res)) {
        return;
      }

      const now = Date.now();
      const recent = (challengeFloodMap.get(vault.id) ?? []).filter((ts) => now - ts < 15_000);
      recent.push(now);
      challengeFloodMap.set(vault.id, recent);
      if (recent.length > 12 && isIntrusionAutoDestroyEnabled(vault)) {
        wipeVaultCompletelyFromDisk(vault.id);
        res.status(410).json({
          destroyedByDefense: true,
          intrusionDetected: true,
          error: 'Ataque automatizado detectado contra o cofre. Todos os dados foram apagados imediatamente sem rastros.',
        });
        return;
      }

      const failedAttempts = vault.defensePolicy?.failedAttempts ?? 0;
      const powDifficulty = failedAttempts === 0 ? 0 : failedAttempts === 1 ? 12 : 16;
      const challengeId = crypto.randomBytes(16).toString('hex');
      const nonceB64 = crypto.randomBytes(32).toString('base64');
      challenges.set(challengeId, {
        id: challengeId,
        vaultId: vault.id,
        nonceB64,
        powDifficulty,
        expiresAt: Date.now() + CHALLENGE_TTL_MS,
      });

      const authMode = vault.authPublicKeyB64 ? 'pq-challenge-v2' : 'hmac-challenge-v1';

      res.json({
        challengeId,
        nonceB64,
        powDifficulty,
        authMode,
        saltHex: vault.saltHex,
        kdfParams: vault.kdfParams,
        encryptedKeyring: vault.encryptedKeyring,
        lockTimer: computeVaultLockTimerInfo(vault),
      });
    } catch (err) {
      res.status(404).json({ error: (err as Error).message });
    }
  });

  // Bloqueia a sessão do cofre e inicia imediatamente o temporizador de 24h para autodestruição
  app.post('/api/vaults/:id/lock', requireVaultSession, (req: Request, res: Response) => {
    try {
      const vault = readVault(req.params.id);
      const nowIso = new Date().toISOString();
      const policy = vault.defensePolicy ?? getDefaultDefensePolicy(vault.createdAt);
      policy.lockedAt = nowIso;
      vault.defensePolicy = policy;
      vault.updatedAt = nowIso;

      appendServerAuditEvent(
        vault,
        'SESSAO_BLOQUEADA',
        'Proprietário',
        `Cofre bloqueado. Temporizador de autodestruição sem rastros (${policy.lockedInactivityHoursLimit ?? 24}h) iniciado.`
      );
      writeVault(vault);

      for (const [tok, rec] of sessions.entries()) {
        if (rec.vaultId === vault.id) {
          sessions.delete(tok);
        }
      }

      res.json({
        locked: true,
        lockTimer: computeVaultLockTimerInfo(vault),
      });
    } catch (err) {
      res.status(400).json({ error: (err as Error).message });
    }
  });

  // Desbloqueia cofre validando desafio de uso único, prova ML-DSA-87/HMAC vinculada ao desafio, bloqueio progressivo e PoW
  app.post('/api/vaults/:id/unlock', unlockRateLimiter, (req: Request, res: Response) => {
    try {
      const vault = readVault(req.params.id);
      if (vault.destroyed) {
        res.status(410).json({ error: 'As chaves deste cofre foram destruídas permanentemente pelo Quantum Zero Trace.' });
        return;
      }
      if (isDeadManExpired(vault)) {
        wipeVaultCompletelyFromDisk(vault.id);
        res.status(410).json({
          destroyedByDefense: true,
          error: 'Temporizador de 24h bloqueado expirado. Todos os arquivos e chaves foram apagados sem deixar rastros.',
        });
        return;
      }
      if (checkProgressiveLockout(req, vault.id, res)) {
        return;
      }

      const body = (req.body ?? {}) as {
        challengeId?: string;
        powNonce?: string;
        authSignatureB64?: string;
        legacyChallengeProofHex?: string;
        authProofHex?: string;
      };

      const ch = consumeSingleUseChallengeForVault(req, vault, body.challengeId, body.powNonce, res);
      if (!ch) return;

      const policy = vault.defensePolicy ?? getDefaultDefensePolicy(vault.createdAt);
      vault.defensePolicy = policy;

      const authResult = verifyUnlockOrAdminProof(vault, ch, body);

      // Senha de Coação (Pânico Silencioso): autodestrói imediatamente sem deixar vestígios
      if (authResult === 'duress') {
        wipeVaultCompletelyFromDisk(vault.id);
        res.status(410).json({
          destroyedByDefense: true,
          duressTriggered: true,
          error: 'Cofre e vestígios locais removidos permanentemente sem rastros.',
        });
        return;
      }

      if (authResult !== 'ok') {
        const lockoutDelayMs = recordProgressiveAuthFailure(req, vault.id);
        policy.failedAttempts = (policy.failedAttempts ?? 0) + 1;

        if (policy.autoDestroyOnMaxAttempts && policy.failedAttempts >= policy.maxFailedAttempts) {
          wipeVaultCompletelyFromDisk(vault.id);
          res.status(410).json({
            destroyedByDefense: true,
            error: `Limite de ${policy.maxFailedAttempts} tentativa(s) incorreta(s) atingido. Todos os arquivos e chaves foram apagados sem deixar rastros.`,
          });
          return;
        }

        let added = 0;
        if (policy.reactiveLayeringEnabled) {
          added = applyHydraDoubleLayer(vault, 'Tentativa de quebra por senha incorreta');
        }

        appendServerAuditEvent(
          vault,
          'TENTATIVA_SENHA_INVALIDA',
          'Autenticação',
          `Tentativa ${policy.failedAttempts}/${policy.maxFailedAttempts} rejeitada por prova criptográfica inválida.`
        );
        if (added > 0) {
          appendServerAuditEvent(
            vault,
            'DEFESA_HIDRA_ATIVADA',
            'QuantumShield',
            `Defesa reativa adicionou +${added} camadas ML-KEM-1024 + AES-256-GCM sobre metadados e arquivos (total acumulado: ${policy.reactiveLayersAdded}).`
          );
        }

        vault.updatedAt = new Date().toISOString();
        writeVault(vault);
        const remaining = Math.max(0, policy.maxFailedAttempts - policy.failedAttempts);
        const retryAfterSec = lockoutDelayMs > 0 ? Math.ceil(lockoutDelayMs / 1000) : 0;
        if (retryAfterSec > 0) res.setHeader('Retry-After', String(retryAfterSec));
        res.status(401).json({
          error:
            added > 0
              ? `Senha mestra incorreta. Defesa Hidra aplicou +${added} camadas pós-quânticas extras. Restam ${remaining} tentativa(s) antes de apagar tudo sem rastros.`
              : `Senha mestra incorreta. Restam ${remaining} tentativa(s) antes de apagar tudo sem rastros.`,
          addedLayers: added,
          remainingAttempts: remaining,
          ...(retryAfterSec > 0 ? { retryAfterSec } : {}),
        });
        return;
      }

      const nowIso = new Date().toISOString();
      policy.failedAttempts = 0;
      policy.lockedAt = null;
      policy.lastSuccessfulUnlockAt = nowIso;
      vault.updatedAt = nowIso;
      clearProgressiveAuthFailure(req, vault.id);
      challengeFloodMap.delete(vault.id);
      invalidSessionProbeCounts.delete(vault.id);
      writeVault(vault);

      const sessionToken = issueSession(vault.id);
      res.json({ sessionToken, envelope: sanitizeVaultForClient(vault) });
    } catch (err) {
      res.status(404).json({ error: (err as Error).message });
    }
  });

  // Recuperação por limiar (Shamir): atualiza credencial mestra se assinada com ML-DSA-87 do cofre
  app.post('/api/vaults/:id/recover', authRateLimiter, (req: Request, res: Response) => {
    try {
      const vault = readVault(req.params.id);
      if (isDeadManExpired(vault)) {
        wipeVaultCompletelyFromDisk(vault.id);
        res.status(410).json({
          destroyedByDefense: true,
          error: 'Temporizador de 24h bloqueado expirado. Todos os dados foram apagados sem rastros.',
        });
        return;
      }
      if (checkProgressiveLockout(req, vault.id, res)) {
        return;
      }
      const body = (req.body ?? {}) as {
        challengeId?: string;
        newSaltHex?: string;
        newKdfParams?: StoredVaultEnvelope['kdfParams'];
        newAuthPublicKeyB64?: string;
        newAuthVerifierHash?: string;
        newPasswordWrappedVaultKey?: Record<string, unknown>;
        signatureB64?: string;
      };

      const hasNewPubKey =
        typeof body.newAuthPublicKeyB64 === 'string' &&
        isValidBase64ExactLength(body.newAuthPublicKeyB64, ML_DSA_87_PUBLIC_KEY_BYTES);
      const hasNewVerifier =
        typeof body.newAuthVerifierHash === 'string' && HEX_64_PATTERN.test(body.newAuthVerifierHash);

      if (
        !body.challengeId ||
        !body.newSaltHex ||
        !HEX_SALT_PATTERN.test(body.newSaltHex) ||
        (!hasNewPubKey && !hasNewVerifier) ||
        !isValidAesGcmEnvelopeStrict(body.newPasswordWrappedVaultKey, { maxCiphertextBytes: 256 }) ||
        !isValidBase64ExactLength(body.signatureB64, ML_DSA_87_SIGNATURE_BYTES)
      ) {
        securityMetrics.validationRejections += 1;
        res.status(400).json({ error: 'Parâmetros de recuperação incompletos ou fora do schema.' });
        return;
      }

      if (usedChallengeIds.has(body.challengeId)) {
        securityMetrics.replayAttemptsBlocked += 1;
        res.status(401).json({ error: 'Desafio de recuperação já utilizado.' });
        return;
      }
      const ch = challenges.get(body.challengeId);
      challenges.delete(body.challengeId);
      if (ch) usedChallengeIds.set(body.challengeId, Date.now());

      if (!ch || ch.vaultId !== vault.id || ch.expiresAt < Date.now()) {
        res.status(401).json({ error: 'Desafio de recuperação expirado ou inválido.' });
        return;
      }

      const dsaPub = new Uint8Array(Buffer.from(vault.dsaPublicKeyB64, 'base64'));
      const sigBytes = new Uint8Array(Buffer.from(body.signatureB64 as string, 'base64'));
      const msgV2 = hasNewPubKey
        ? `COFRE-RECOVER-v2|${vault.id}|${ch.id}|${ch.nonceB64}|${body.newAuthPublicKeyB64}`
        : null;
      const msgV1 = hasNewVerifier
        ? `COFRE-RECOVER-v1|${vault.id}|${ch.nonceB64}|${body.newAuthVerifierHash}`
        : null;

      const validSig =
        (msgV2 && ml_dsa87.verify(sigBytes, new TextEncoder().encode(msgV2), dsaPub)) ||
        (msgV1 && ml_dsa87.verify(sigBytes, new TextEncoder().encode(msgV1), dsaPub));

      if (!validSig) {
        recordProgressiveAuthFailure(req, vault.id);
        if (isIntrusionAutoDestroyEnabled(vault)) {
          wipeVaultCompletelyFromDisk(vault.id);
          res.status(410).json({
            destroyedByDefense: true,
            intrusionDetected: true,
            error: 'Assinatura ML-DSA-87 falsa detectada na recuperação. Cofre apagado imediatamente sem rastros.',
          });
          return;
        }
        res.status(403).json({ error: 'Assinatura ML-DSA-87 de recuperação inválida.' });
        return;
      }

      if (body.newKdfParams && !isValidKdfParamsStrict(body.newKdfParams)) {
        securityMetrics.validationRejections += 1;
        if (isIntrusionAutoDestroyEnabled(vault)) {
          wipeVaultCompletelyFromDisk(vault.id);
          res.status(410).json({
            destroyedByDefense: true,
            intrusionDetected: true,
            error: 'Tentativa de rebaixamento Argon2id detectada. Cofre apagado imediatamente sem rastros.',
          });
          return;
        }
        res.status(400).json({ error: 'Parâmetros Argon2id de recuperação fora dos limites seguros.' });
        return;
      }
      const nowIso = new Date().toISOString();
      vault.saltHex = body.newSaltHex;
      if (body.newKdfParams) vault.kdfParams = body.newKdfParams;
      if (hasNewPubKey) {
        vault.authPublicKeyB64 = body.newAuthPublicKeyB64;
        delete vault.authVerifierHash;
      } else if (hasNewVerifier) {
        vault.authVerifierHash = body.newAuthVerifierHash;
      }
      vault.passwordWrappedVaultKey = body.newPasswordWrappedVaultKey as Record<string, unknown>;
      vault.updatedAt = nowIso;
      if (vault.defensePolicy) {
        vault.defensePolicy.failedAttempts = 0;
        vault.defensePolicy.lockedAt = null;
        vault.defensePolicy.lastSuccessfulUnlockAt = nowIso;
      }
      clearProgressiveAuthFailure(req, vault.id);

      // Revoga todas as sessões anteriores após troca de credencial
      for (const [tok, rec] of sessions.entries()) {
        if (rec.vaultId === vault.id) sessions.delete(tok);
      }

      appendServerAuditEvent(
        vault,
        'COFRE_RECUPERADO',
        'Recuperação Shamir',
        'Chave mestra redefinida após reconstrução por limiar K-de-N e prova ML-DSA-87. Sessões anteriores revogadas.'
      );
      writeVault(vault);

      const sessionToken = issueSession(vault.id);
      res.json({ sessionToken, envelope: sanitizeVaultForClient(vault) });
    } catch (err) {
      res.status(400).json({ error: (err as Error).message });
    }
  });

  // Lista todos os arquivos cifrados na pasta opaca (para exportação de backup / rotação)
  app.get('/api/vaults/:id/files', requireVaultSession, (req: Request, res: Response) => {
    try {
      const vault = readVault(req.params.id);
      const dir = getVaultDir(vault.id);
      const files = [];
      for (const sub of ['d', 'files']) {
        const filesDir = resolveSafePath(dir, sub);
        if (!fs.existsSync(filesDir)) continue;
        for (const name of fs.readdirSync(filesDir)) {
          if (name.startsWith('c_') || name.startsWith('chk_')) continue;
          if (!name.endsWith('.qbin') && !name.endsWith('.json')) continue;
          const filePath = resolveSafePath(filesDir, name);
          const relKey = `${sub}/${name}`;
          const expectedHash = vault.diskManifest?.[relKey];
          if (expectedHash) {
            const actualHash = sha256HexBytesServer(fs.readFileSync(filePath));
            if (actualHash !== expectedHash) {
              pushVaultSecurityAlert(vault.id, {
                category: 'CORRUPCAO_DISCO',
                severity: 'CRITICO',
                summary: `Corrupção/adulteração detectada ao ler ${relKey}. Entrega bloqueada.`,
                ruleIds: ['DISK-READ-HASH-MISMATCH'],
              });
              res.status(409).json({
                error:
                  'Alerta Anti-Malware: arquivo cifrado em disco foi alterado fora do protocolo do cofre. Execução bloqueada para proteger os dados.',
              });
              return;
            }
          }
          files.push(JSON.parse(fs.readFileSync(filePath, 'utf-8')));
        }
      }
      res.json({ files });
    } catch (err) {
      res.status(400).json({ error: (err as Error).message });
    }
  });

  // Obtém contêiner cifrado de um arquivo específico com guarda anti-exfiltração e verificação de hash
  app.get('/api/vaults/:id/files/:fileId', requireVaultSession, (req: Request, res: Response) => {
    try {
      const vault = readVault(req.params.id);
      const token = (req.headers.authorization || '').slice('Bearer '.length).trim();
      const burstKey = `${vault.id}:${token}`;
      const now = Date.now();
      const reads = (fileReadBurstMap.get(burstKey) ?? []).filter((ts) => now - ts < 10_000);
      reads.push(now);
      fileReadBurstMap.set(burstKey, reads);

      if (reads.length > 25) {
        sessions.delete(token);
        fileReadBurstMap.delete(burstKey);
        pushVaultSecurityAlert(vault.id, {
          category: 'EXFILTRACAO',
          severity: 'CRITICO',
          summary:
            'Extração em massa anômala bloqueada (mais de 25 leituras em 10s). Sessão revogada automaticamente.',
          ruleIds: ['ANTI-EXFIL-BURST'],
        });
        appendServerAuditEvent(
          vault,
          'ALERTA_EXFILTRACAO',
          'Guarda Anti-Exfiltração',
          'Padrão anômalo de leitura em massa detectado; token de sessão revogado preventivamente.'
        );
        writeVault(vault);
        res.status(429).json({
          exfiltrationBlocked: true,
          error:
            'Atividade anômala de extração em massa bloqueada pelo Guarda Anti-Exfiltração. Sessão encerrada por segurança.',
        });
        return;
      }

      const fid = assertSafeId(req.params.fileId, 'arquivo');
      const filePath = resolveVaultFileReadPath(vault.id, fid);
      if (!filePath || !fs.existsSync(filePath)) {
        res.status(404).json({ error: 'Arquivo cifrado não encontrado.' });
        return;
      }

      const relKey = `d/${path.basename(filePath)}`;
      const expectedHash = vault.diskManifest?.[relKey];
      if (expectedHash) {
        const actualHash = sha256HexBytesServer(fs.readFileSync(filePath));
        if (actualHash !== expectedHash) {
          pushVaultSecurityAlert(vault.id, {
            category: 'CORRUPCAO_DISCO',
            severity: 'CRITICO',
            summary: `Adulteração/corrupção detectada em ${relKey} antes da decifragem.`,
            ruleIds: ['DISK-READ-HASH-MISMATCH'],
          });
          res.status(409).json({
            error:
              'Alerta Anti-Malware: este arquivo cifrado sofreu modificação externa em disco e foi bloqueado antes da decifragem.',
          });
          return;
        }
      }

      const payload = JSON.parse(fs.readFileSync(filePath, 'utf-8'));
      res.json({ payload });
    } catch (err) {
      res.status(400).json({ error: (err as Error).message });
    }
  });

  // Armazena novo arquivo cifrado na pasta criptografada (.qbin) + verifica capacidade real do SSD/HD/NVMe
  app.post('/api/vaults/:id/files', requireVaultSession, (req: Request, res: Response) => {
    try {
      const vault = readVault(req.params.id);
      const { fileId, container, payload, encryptedMetadata, auditEntry } = req.body as {
        fileId?: string;
        container?: Record<string, unknown>;
        payload?: Record<string, unknown> & { fileId: string };
        encryptedMetadata?: Record<string, unknown>;
        auditEntry?: StoredAuditEntry;
      };
      if ((!container && !payload) || !encryptedMetadata || !auditEntry) {
        res.status(400).json({ error: 'Contêiner/payload cifrado, metadados e auditoria obrigatórios.' });
        return;
      }

      const fid = assertSafeId(fileId ?? payload?.fileId, 'arquivo');
      const diskObject =
        container && isFolderPqcContainerServer(container)
          ? container
          : sealJsonServerPqc(payload, vault.kemPublicKeyB64, 'COFRE-FOLDER-ITEM-v2');
      const serialized = JSON.stringify(diskObject, null, 2);
      assertSufficientDriveSpace(Buffer.byteLength(serialized, 'utf-8'));

      verifyAndAppendClientAuditEntry(vault, auditEntry);

      const filesDir = resolveSafePath(getVaultDir(vault.id), 'd');
      fs.mkdirSync(filesDir, { recursive: true });
      const filePath = resolveSafePath(filesDir, getOpaqueItemFileName(vault.id, 'F', fid));
      atomicWriteFileSync(filePath, serialized);

      vault.encryptedMetadata = encryptedMetadata;
      vault.metadataOnionLayers = [];
      vault.updatedAt = new Date().toISOString();
      writeVault(vault);

      res.status(201).json({ envelope: sanitizeVaultForClient(vault) });
    } catch (err) {
      const typed = err as Error & { status?: number; isTamperIntrusion?: boolean };
      if (typed.isTamperIntrusion) {
        try {
          const vault = readVault(req.params.id);
          if (isIntrusionAutoDestroyEnabled(vault)) {
            wipeVaultCompletelyFromDisk(vault.id);
            res.status(410).json({
              destroyedByDefense: true,
              intrusionDetected: true,
              error: 'Adulteração criptográfica detectada. Cofre apagado imediatamente sem rastros.',
            });
            return;
          }
        } catch {
          // ignora
        }
      }
      const status = typed.status || 400;
      res.status(status).json({ error: typed.message });
    }
  });

  // Upload/download de arquivos grandes cifrados em blocos (1 MiB – 4 MiB) sem carregar tudo em RAM
  app.post('/api/vaults/:id/files/chunked/init', requireVaultSession, (req: Request, res: Response) => {
    try {
      const vault = readVault(req.params.id);
      const body = (req.body ?? {}) as {
        fileId?: string;
        chunkCount?: number;
        chunkSizeBytes?: number;
        totalSizeBytes?: number;
      };
      const fid = assertSafeId(body.fileId, 'arquivo');
      if (
        typeof body.chunkCount !== 'number' ||
        !Number.isInteger(body.chunkCount) ||
        body.chunkCount < 1 ||
        body.chunkCount > 20_000 ||
        typeof body.chunkSizeBytes !== 'number' ||
        !Number.isInteger(body.chunkSizeBytes) ||
        body.chunkSizeBytes < 64 * 1024 ||
        body.chunkSizeBytes > 4 * 1024 * 1024 ||
        typeof body.totalSizeBytes !== 'number' ||
        body.totalSizeBytes < 0 ||
        body.totalSizeBytes > body.chunkCount * body.chunkSizeBytes
      ) {
        securityMetrics.validationRejections += 1;
        res.status(400).json({ error: 'Parâmetros de inicialização de blocos inválidos.' });
        return;
      }
      assertSufficientDriveSpace(body.totalSizeBytes + body.chunkCount * 32);
      chunkUploadSessions.set(`${vault.id}:${fid}`, {
        vaultId: vault.id,
        fileId: fid,
        chunkCount: body.chunkCount,
        chunkSizeBytes: body.chunkSizeBytes,
        totalSizeBytes: body.totalSizeBytes,
        uploadedIndices: new Set<number>(),
        createdAt: Date.now(),
      });
      res.status(201).json({ initialized: true, fileId: fid });
    } catch (err) {
      const status = (err as { status?: number }).status || 400;
      res.status(status).json({ error: (err as Error).message });
    }
  });

  app.post(
    '/api/vaults/:id/files/chunked/:fileId/chunk/:index',
    requireVaultSession,
    express.raw({ type: 'application/octet-stream', limit: MAX_CHUNK_UPLOAD_BYTES }),
    (req: Request, res: Response) => {
      try {
        const vault = readVault(req.params.id);
        const fid = assertSafeId(req.params.fileId, 'arquivo');
        const index = Number(req.params.index);
        if (!Number.isInteger(index) || index < 0 || index >= 20_000) {
          securityMetrics.validationRejections += 1;
          res.status(400).json({ error: 'Índice de bloco inválido.' });
          return;
        }
        const sess = chunkUploadSessions.get(`${vault.id}:${fid}`);
        if (!sess || index >= sess.chunkCount) {
          res.status(400).json({ error: 'Sessão de envio em blocos inexistente ou índice fora do intervalo.' });
          return;
        }
        const rawBuf = Buffer.isBuffer(req.body) ? req.body : Buffer.alloc(0);
        if (rawBuf.byteLength < 16 || rawBuf.byteLength > MAX_CHUNK_UPLOAD_BYTES) {
          securityMetrics.validationRejections += 1;
          res.status(400).json({ error: 'Tamanho de bloco cifrado inválido.' });
          return;
        }
        assertSufficientDriveSpace(rawBuf.byteLength);
        const filesDir = resolveSafePath(getVaultDir(vault.id), 'd');
        fs.mkdirSync(filesDir, { recursive: true });
        const chunkPath = resolveSafePath(filesDir, getChunkFileName(vault.id, fid, index));
        atomicWriteFileSync(chunkPath, rawBuf);
        sess.uploadedIndices.add(index);
        res.status(201).json({ stored: true, index, bytes: rawBuf.byteLength });
      } catch (err) {
        const status = (err as { status?: number }).status || 400;
        res.status(status).json({ error: (err as Error).message });
      }
    }
  );

  app.post(
    '/api/vaults/:id/files/chunked/:fileId/commit',
    requireVaultSession,
    (req: Request, res: Response) => {
      try {
        const vault = readVault(req.params.id);
        const fid = assertSafeId(req.params.fileId, 'arquivo');
        const body = (req.body ?? {}) as {
          manifest?: Record<string, unknown>;
          container?: Record<string, unknown>;
          encryptedMetadata?: Record<string, unknown>;
          auditEntry?: StoredAuditEntry;
        };
        const manifestCheck = validateChunkManifestSchema(body.manifest);
        if (
          !manifestCheck.valid ||
          !body.container ||
          !isFolderPqcContainerServer(body.container) ||
          !isValidAesGcmEnvelopeStrict(body.encryptedMetadata) ||
          !body.auditEntry
        ) {
          securityMetrics.validationRejections += 1;
          res.status(400).json({ error: manifestCheck.reason || 'Manifesto ou envelope de blocos inválido.' });
          return;
        }
        const m = body.manifest as { fileId: string; vaultId: string; chunkCount: number };
        if (m.fileId !== fid || m.vaultId !== vault.id) {
          securityMetrics.validationRejections += 1;
          res.status(400).json({ error: 'Manifesto divergente do arquivo ou cofre alvo.' });
          return;
        }

        const filesDir = resolveSafePath(getVaultDir(vault.id), 'd');
        for (let i = 0; i < m.chunkCount; i++) {
          const cp = resolveSafePath(filesDir, getChunkFileName(vault.id, fid, i));
          if (!fs.existsSync(cp)) {
            res.status(400).json({ error: `Bloco obrigatório ausente no disco (índice ${i}).` });
            return;
          }
        }

        verifyAndAppendClientAuditEntry(vault, body.auditEntry);

        const manifestPath = resolveSafePath(filesDir, getOpaqueItemFileName(vault.id, 'F', fid));
        atomicWriteFileSync(manifestPath, JSON.stringify(body.container, null, 2));
        chunkUploadSessions.delete(`${vault.id}:${fid}`);

        vault.encryptedMetadata = body.encryptedMetadata as Record<string, unknown>;
        vault.metadataOnionLayers = [];
        vault.updatedAt = new Date().toISOString();
        writeVault(vault);

        res.status(201).json({ envelope: sanitizeVaultForClient(vault) });
      } catch (err) {
        if (maybeHandleTamperIntrusion(req.params.id, res, err)) return;
        res.status(400).json({ error: (err as Error).message });
      }
    }
  );

  app.get(
    '/api/vaults/:id/files/chunked/:fileId/chunk/:index',
    requireVaultSession,
    (req: Request, res: Response) => {
      try {
        const vault = readVault(req.params.id);
        const fid = assertSafeId(req.params.fileId, 'arquivo');
        const index = Number(req.params.index);
        if (!Number.isInteger(index) || index < 0 || index >= 20_000) {
          res.status(400).json({ error: 'Índice de bloco inválido.' });
          return;
        }
        const chunkName = getChunkFileName(vault.id, fid, index);
        const chunkPath = resolveSafePath(getVaultDir(vault.id), 'd', chunkName);
        if (!fs.existsSync(chunkPath)) {
          res.status(404).json({ error: 'Bloco cifrado não encontrado.' });
          return;
        }
        const data = fs.readFileSync(chunkPath);
        const expectedHash = vault.diskManifest?.[`d/${chunkName}`];
        if (expectedHash && sha256HexBytesServer(data) !== expectedHash) {
          pushVaultSecurityAlert(vault.id, {
            category: 'CORRUPCAO_DISCO',
            severity: 'CRITICO',
            summary: `Adulteração detectada no bloco d/${chunkName}. Leitura bloqueada.`,
            ruleIds: ['DISK-CHUNK-HASH-MISMATCH'],
          });
          res.status(409).json({ error: 'Integridade do bloco cifrado violada em disco.' });
          return;
        }
        res.setHeader('Content-Type', 'application/octet-stream');
        res.send(data);
      } catch (err) {
        res.status(400).json({ error: (err as Error).message });
      }
    }
  );

  // Remove arquivo cifrado (+ eventuais blocos) + atualiza metadados cifrados + registra auditoria
  app.delete('/api/vaults/:id/files/:fileId', requireVaultSession, (req: Request, res: Response) => {
    try {
      const vault = readVault(req.params.id);
      const fid = assertSafeId(req.params.fileId, 'arquivo');
      const { encryptedMetadata, auditEntry } = req.body as {
        encryptedMetadata?: Record<string, unknown>;
        auditEntry?: StoredAuditEntry;
      };
      if (!encryptedMetadata || !auditEntry) {
        res.status(400).json({ error: 'Metadados e auditoria obrigatórios para remoção.' });
        return;
      }

      verifyAndAppendClientAuditEntry(vault, auditEntry);

      const filePath = resolveVaultFileReadPath(vault.id, fid);
      if (filePath && fs.existsSync(filePath)) {
        cryptographicPurgeFileOnDisk(filePath);
      }
      const dDir = resolveSafePath(getVaultDir(vault.id), 'd');
      if (fs.existsSync(dDir)) {
        const prefix = `${getChunkOpaquePrefix(vault.id, fid)}_`;
        for (const fname of fs.readdirSync(dDir)) {
          if (fname.startsWith(prefix)) {
            shredFileZeroTrace(resolveSafePath(dDir, fname));
          }
        }
      }

      vault.encryptedMetadata = encryptedMetadata;
      vault.metadataOnionLayers = [];
      vault.updatedAt = new Date().toISOString();
      writeVault(vault);

      res.json({ envelope: sanitizeVaultForClient(vault) });
    } catch (err) {
      if (maybeHandleTamperIntrusion(req.params.id, res, err)) return;
      res.status(400).json({ error: (err as Error).message });
    }
  });

  // Rotaciona chaves pós-quânticas e re-sela pasta criptografada, auditoria e snapshots
  app.put('/api/vaults/:id/keyring', requireVaultSession, (req: Request, res: Response) => {
    try {
      const vault = readVault(req.params.id);
      const body = req.body as {
        keyVersion: number;
        encryptedKeyring: Record<string, unknown>;
        kemPublicKeyB64: string;
        dsaPublicKeyB64: string;
        kemPublicKeyFingerprint: string;
        dsaPublicKeyFingerprint: string;
        rewrappedFiles: Array<
          | { fileId: string; container: Record<string, unknown> }
          | (Record<string, unknown> & { fileId: string })
        >;
        reSealedAuditEntries?: Array<Record<string, unknown>>;
        reSealedSnapshots?: Array<Record<string, unknown>>;
        reSealedReports?: Array<Record<string, unknown>>;
        encryptedMetadata: Record<string, unknown>;
        auditEntry: StoredAuditEntry;
      };

      if (
        !Number.isInteger(body.keyVersion) ||
        body.keyVersion !== vault.keyVersion + 1 ||
        !isValidBase64ExactLength(body.kemPublicKeyB64, ML_KEM_1024_PUBLIC_KEY_BYTES) ||
        !isValidBase64ExactLength(body.dsaPublicKeyB64, ML_DSA_87_PUBLIC_KEY_BYTES) ||
        !isValidAesGcmEnvelopeStrict(body.encryptedKeyring, { maxCiphertextBytes: 64 * 1024 }) ||
        !isValidAesGcmEnvelopeStrict(body.encryptedMetadata, { maxCiphertextBytes: 16 * 1024 * 1024 })
      ) {
        securityMetrics.validationRejections += 1;
        res.status(400).json({ error: 'Parâmetros de rotação de chaves inválidos ou versão fora de sequência.' });
        return;
      }

      const existingAuditCount = Array.isArray(vault.sealedAuditEntries)
        ? vault.sealedAuditEntries.length
        : 0;
      if (
        Array.isArray(body.reSealedAuditEntries) &&
        body.reSealedAuditEntries.length === existingAuditCount &&
        body.reSealedAuditEntries.every((item) => isFolderPqcContainerServer(item))
      ) {
        vault.sealedAuditEntries = body.reSealedAuditEntries;
      }

      const existingSnapCount = Array.isArray(vault.sealedSnapshots)
        ? vault.sealedSnapshots.length
        : 0;
      if (
        Array.isArray(body.reSealedSnapshots) &&
        body.reSealedSnapshots.length === existingSnapCount &&
        body.reSealedSnapshots.every((item) => isFolderPqcContainerServer(item))
      ) {
        vault.sealedSnapshots = body.reSealedSnapshots;
      }

      if (
        Array.isArray(body.reSealedReports) &&
        body.reSealedReports.every((item) => isFolderPqcContainerServer(item))
      ) {
        writeZeroTraceFile(vault.id, 'zero_trace_reports.json', body.reSealedReports);
      }

      verifyAndAppendClientAuditEntry(
        vault,
        body.auditEntry,
        body.dsaPublicKeyB64,
        body.kemPublicKeyB64
      );

      const opaqueDir = resolveSafePath(getVaultDir(vault.id), 'd');
      fs.mkdirSync(opaqueDir, { recursive: true });
      const legacyDir = resolveSafePath(getVaultDir(vault.id), 'files');

      for (const rf of body.rewrappedFiles ?? []) {
        const fid = assertSafeId(rf.fileId, 'arquivo');
        const containerObj =
          'container' in rf && isFolderPqcContainerServer(rf.container)
            ? rf.container
            : sealJsonServerPqc(rf, body.kemPublicKeyB64, 'COFRE-FOLDER-ITEM-v2');
        const fp = resolveSafePath(opaqueDir, getOpaqueItemFileName(vault.id, 'F', fid));
        atomicWriteFileSync(fp, JSON.stringify(containerObj, null, 2));

        const legacyFp = resolveSafePath(legacyDir, `${fid}.json`);
        if (fs.existsSync(legacyFp)) {
          cryptographicPurgeFileOnDisk(legacyFp);
        }
      }

      vault.keyVersion = body.keyVersion;
      vault.encryptedKeyring = body.encryptedKeyring;
      vault.kemPublicKeyB64 = body.kemPublicKeyB64;
      vault.dsaPublicKeyB64 = body.dsaPublicKeyB64;
      vault.kemPublicKeyFingerprint = body.kemPublicKeyFingerprint;
      vault.dsaPublicKeyFingerprint = body.dsaPublicKeyFingerprint;
      vault.encryptedMetadata = body.encryptedMetadata;
      vault.metadataOnionLayers = [];
      vault.updatedAt = new Date().toISOString();
      writeVault(vault);

      res.json({ envelope: sanitizeVaultForClient(vault) });
    } catch (err) {
      const typed = err as Error & { isTamperIntrusion?: boolean };
      if (typed.isTamperIntrusion) {
        try {
          const vault = readVault(req.params.id);
          if (isIntrusionAutoDestroyEnabled(vault)) {
            wipeVaultCompletelyFromDisk(vault.id);
            res.status(410).json({
              destroyedByDefense: true,
              intrusionDetected: true,
              error: 'Adulteração criptográfica detectada. Cofre apagado imediatamente sem rastros.',
            });
            return;
          }
        } catch {
          // ignora
        }
      }
      res.status(400).json({ error: typed.message });
    }
  });

  // Registra evento de auditoria assinado pelo cliente
  app.post('/api/vaults/:id/audit', requireVaultSession, (req: Request, res: Response) => {
    try {
      const vault = readVault(req.params.id);
      const { auditEntry } = req.body as { auditEntry?: StoredAuditEntry };
      if (!auditEntry) {
        res.status(400).json({ error: 'Registro de auditoria obrigatório.' });
        return;
      }
      verifyAndAppendClientAuditEntry(vault, auditEntry);
      vault.updatedAt = new Date().toISOString();
      writeVault(vault);
      res.json({ envelope: sanitizeVaultForClient(vault) });
    } catch (err) {
      const typed = err as Error & { isTamperIntrusion?: boolean };
      if (typed.isTamperIntrusion) {
        try {
          const vault = readVault(req.params.id);
          if (isIntrusionAutoDestroyEnabled(vault)) {
            wipeVaultCompletelyFromDisk(vault.id);
            res.status(410).json({
              destroyedByDefense: true,
              intrusionDetected: true,
              error: 'Adulteração de auditoria ML-DSA-87 detectada. Cofre apagado imediatamente sem rastros.',
            });
            return;
          }
        } catch {
          // ignora
        }
      }
      res.status(400).json({ error: typed.message });
    }
  });

  // Salva snapshot cifrado na pasta criptografada do servidor
  app.post('/api/vaults/:id/snapshots', requireVaultSession, (req: Request, res: Response) => {
    try {
      const vault = readVault(req.params.id);
      const { snapshotId, label, bundle, auditEntry } = req.body as {
        snapshotId?: string;
        label?: string;
        bundle?: Record<string, unknown> & { bundleSha256: string };
        auditEntry?: StoredAuditEntry;
      };
      if (!snapshotId || !bundle || !auditEntry) {
        res.status(400).json({ error: 'Dados do snapshot inválidos.' });
        return;
      }
      const sid = assertSafeId(snapshotId, 'snapshot');
      const sealedSnap = sealJsonServerPqc(bundle, vault.kemPublicKeyB64, 'COFRE-SNAP-v2');
      const rawJson = JSON.stringify(sealedSnap, null, 2);
      assertSufficientDriveSpace(Buffer.byteLength(rawJson, 'utf-8'));

      verifyAndAppendClientAuditEntry(vault, auditEntry);

      const snapDir = resolveSafePath(getVaultDir(vault.id), 's');
      fs.mkdirSync(snapDir, { recursive: true });
      const snapPath = resolveSafePath(snapDir, getOpaqueItemFileName(vault.id, 'S', sid));
      atomicWriteFileSync(snapPath, rawJson);

      const meta: StoredSnapshotMeta = {
        id: sid,
        label: (label || 'Snapshot Cifrado').slice(0, 80),
        createdAt: new Date().toISOString(),
        fileCount: Array.isArray((bundle as { files?: unknown[] }).files)
          ? ((bundle as { files?: unknown[] }).files?.length ?? 0)
          : 0,
        sizeBytes: Buffer.byteLength(rawJson, 'utf-8'),
        bundleSha256: bundle.bundleSha256,
      };

      vault.sealedSnapshots = [
        sealJsonServerPqc(meta, vault.kemPublicKeyB64, 'COFRE-SNAP-META-v2'),
        ...(vault.sealedSnapshots ?? []),
      ];
      vault.snapshots = [];
      vault.updatedAt = new Date().toISOString();
      writeVault(vault);

      res.status(201).json({ envelope: sanitizeVaultForClient(vault), snapshot: meta });
    } catch (err) {
      if (maybeHandleTamperIntrusion(req.params.id, res, err)) return;
      const status = (err as { status?: number }).status || 400;
      res.status(status).json({ error: (err as Error).message });
    }
  });

  // Baixa snapshot cifrado salvo no servidor
  app.get('/api/vaults/:id/snapshots/:snapshotId', requireVaultSession, (req: Request, res: Response) => {
    try {
      const sid = assertSafeId(req.params.snapshotId, 'snapshot');
      const snapPath = resolveVaultSnapshotReadPath(req.params.id, sid);
      if (!snapPath || !fs.existsSync(snapPath)) {
        res.status(404).json({ error: 'Snapshot não encontrado.' });
        return;
      }
      const bundle = JSON.parse(fs.readFileSync(snapPath, 'utf-8'));
      res.json({ bundle });
    } catch (err) {
      res.status(400).json({ error: (err as Error).message });
    }
  });

  // Remove um cofre completo sem deixar vestígios
  app.delete('/api/vaults/:id', requireVaultSession, (req: Request, res: Response) => {
    try {
      wipeVaultCompletelyFromDisk(req.params.id);
      res.json({ deleted: true });
    } catch (err) {
      res.status(400).json({ error: (err as Error).message });
    }
  });

  // =========================================================================
  // QUANTUM ZERO TRACE: Sanitização e Destruição Criptográfica (NIST 800-88)
  // =========================================================================

  app.get('/api/vaults/:id/zero-trace/devices', requireVaultSession, (_req: Request, res: Response) => {
    try {
      res.json(inspectHostStorageDevices());
    } catch (err) {
      res.status(500).json({ error: (err as Error).message });
    }
  });

  app.get('/api/vaults/:id/zero-trace/reports', requireVaultSession, (req: Request, res: Response) => {
    try {
      const vaultId = assertSafeId(req.params.id, 'cofre');
      const reports = readZeroTraceFile<Array<Record<string, unknown>>>(vaultId, 'zero_trace_reports.json', []);
      const journal = readZeroTraceFile<Array<Record<string, unknown>>>(vaultId, 'zero_trace_journal.json', []);
      res.json({ reports, journal });
    } catch (err) {
      res.status(400).json({ error: (err as Error).message });
    }
  });

  app.post('/api/vaults/:id/zero-trace/file-erase', requireVaultSession, (req: Request, res: Response) => {
    try {
      const vault = readVault(req.params.id);
      const body = req.body as {
        fileId?: string;
        fileName?: string;
        confirmationFlag?: boolean;
        encryptedMetadata?: Record<string, unknown>;
        auditEntry?: StoredAuditEntry;
        report?: Record<string, unknown>;
        journalEntry?: Record<string, unknown> & { journalId: string };
      };

      if (!body.confirmationFlag) {
        res.status(400).json({ error: 'Confirmação explícita obrigatória para exclusão criptográfica.' });
        return;
      }
      const fid = assertSafeId(body.fileId, 'arquivo');
      if (!body.encryptedMetadata || !body.auditEntry || !body.report || !body.journalEntry) {
        res.status(400).json({ error: 'Dados obrigatórios de metadados, auditoria, journal ou relatório ausentes.' });
        return;
      }

      verifyAndAppendClientAuditEntry(vault, body.auditEntry);

      const journal = readZeroTraceFile<Array<Record<string, unknown>>>(vault.id, 'zero_trace_journal.json', []);
      const jEntry: Record<string, unknown> = {
        journalId: body.journalEntry.journalId,
        vaultId: vault.id,
        scope: body.journalEntry.scope,
        targetId: fid,
        targetLabel: 'SIGILOSO_EM_DISCO',
        sealedDetails: sealJsonServerPqc(
          { targetLabel: body.journalEntry.targetLabel || fid },
          vault.kemPublicKeyB64,
          'COFRE-ZT-JOURNAL-v2'
        ),
        state: 'PENDING',
        startedAt: body.journalEntry.startedAt || new Date().toISOString(),
        updatedAt: new Date().toISOString(),
      };
      journal.unshift(jEntry);
      writeZeroTraceFile(vault.id, 'zero_trace_journal.json', journal);

      const filePath = resolveVaultFileReadPath(vault.id, fid);
      if (filePath) {
        cryptographicPurgeFileOnDisk(filePath);
      }
      jEntry.state = 'KEYS_DESTROYED';
      jEntry.updatedAt = new Date().toISOString();
      writeZeroTraceFile(vault.id, 'zero_trace_journal.json', journal);

      vault.encryptedMetadata = body.encryptedMetadata;
      vault.metadataOnionLayers = [];
      vault.updatedAt = new Date().toISOString();
      writeVault(vault);

      jEntry.state = 'COMMITTED';
      jEntry.updatedAt = new Date().toISOString();
      writeZeroTraceFile(vault.id, 'zero_trace_journal.json', journal);

      const reports = readZeroTraceFile<Array<Record<string, unknown>>>(vault.id, 'zero_trace_reports.json', []);
      reports.unshift(sealJsonServerPqc(body.report, vault.kemPublicKeyB64, 'COFRE-ZT-REPORT-v2'));
      writeZeroTraceFile(vault.id, 'zero_trace_reports.json', reports);

      res.json({ envelope: sanitizeVaultForClient(vault), report: body.report, journal });
    } catch (err) {
      if (maybeHandleTamperIntrusion(req.params.id, res, err)) return;
      res.status(400).json({ error: (err as Error).message });
    }
  });

  app.post('/api/vaults/:id/zero-trace/vault-destroy', requireVaultSession, (req: Request, res: Response) => {
    try {
      const vault = readVault(req.params.id);
      const body = (req.body ?? {}) as {
        challengeId?: string;
        powNonce?: string;
        authSignatureB64?: string;
        legacyChallengeProofHex?: string;
        authProofHex?: string;
        confirmationPhrase?: string;
        includeSnapshots?: boolean;
        journalId?: string;
      };

      const ch = consumeSingleUseChallengeForVault(req, vault, body.challengeId, body.powNonce, res);
      if (!ch) return;
      if (verifyUnlockOrAdminProof(vault, ch, body) !== 'ok') {
        recordProgressiveAuthFailure(req, vault.id);
        appendServerAuditEvent(
          vault,
          'TENTATIVA_SENHA_INVALIDA',
          'Quantum Zero Trace',
          'Tentativa não autorizada de destruição total de chaves rejeitada.'
        );
        writeVault(vault);
        res.status(403).json({ error: 'Autorização administrativa negada: senha mestra incorreta.' });
        return;
      }

      const expectedPhrase = `DESTRUIR-${vault.id}`;
      if (body.confirmationPhrase !== expectedPhrase) {
        res.status(400).json({
          error: `Confirmação explícita inválida. Digite exatamente "${expectedPhrase}".`,
        });
        return;
      }

      const journal = readZeroTraceFile<Array<Record<string, unknown>>>(vault.id, 'zero_trace_journal.json', []);
      const journalId = body.journalId || `jr-destroy-${Date.now().toString(36)}`;
      const jEntry: Record<string, unknown> = {
        journalId,
        vaultId: vault.id,
        scope: 'CHAVES_COFRE',
        targetId: vault.id,
        targetLabel: 'CHAVES_DESTRUIDAS',
        state: 'PENDING',
        startedAt: new Date().toISOString(),
        updatedAt: new Date().toISOString(),
        includeSnapshots: Boolean(body.includeSnapshots),
      };
      journal.unshift(jEntry);
      writeZeroTraceFile(vault.id, 'zero_trace_journal.json', journal);

      // 1) Expurga todas as DEKs e contêineres .qbin / .json de arquivos em disco
      const vDir = getVaultDir(vault.id);
      let purgedFiles = 0;
      for (const sub of ['d', 'files']) {
        const filesDir = resolveSafePath(vDir, sub);
        if (!fs.existsSync(filesDir)) continue;
        for (const f of fs.readdirSync(filesDir)) {
          if (!f.endsWith('.qbin') && !f.endsWith('.json')) continue;
          cryptographicPurgeFileOnDisk(resolveSafePath(filesDir, f));
          purgedFiles += 1;
        }
      }

      jEntry.state = 'KEYS_DESTROYED';
      jEntry.updatedAt = new Date().toISOString();
      writeZeroTraceFile(vault.id, 'zero_trace_journal.json', journal);

      // 2) Opcionalmente expurga snapshots no servidor
      let purgedSnapshots = 0;
      const existingSnapshotCount = Array.isArray(vault.sealedSnapshots)
        ? vault.sealedSnapshots.length
        : Array.isArray(vault.snapshots)
        ? vault.snapshots.length
        : 0;
      if (body.includeSnapshots) {
        for (const sub of ['s', 'snapshots']) {
          const snapDir = resolveSafePath(vDir, sub);
          if (!fs.existsSync(snapDir)) continue;
          for (const s of fs.readdirSync(snapDir)) {
            if (!s.endsWith('.qbin') && !s.endsWith('.json')) continue;
            cryptographicPurgeFileOnDisk(resolveSafePath(snapDir, s));
            purgedSnapshots += 1;
          }
        }
        vault.sealedSnapshots = [];
        vault.snapshots = [];
      }

      // 3) Destrói o chaveiro cifrado, KEK wrapper, metadados e verificador de senha
      vault.destroyed = true;
      vault.authVerifierHash = '0'.repeat(64);
      vault.passwordWrappedVaultKey = { destroyed: true };
      vault.encryptedKeyring = { destroyed: true };
      vault.encryptedMetadata = { destroyed: true };
      vault.sealedAuditEntries = [];
      vault.kemPublicKeyB64 = 'DESTROYED';
      vault.updatedAt = new Date().toISOString();

      appendServerAuditEvent(
        vault,
        'CHAVES_ROTACIONADAS',
        'Quantum Zero Trace',
        `Destruição total das chaves do cofre executada (${purgedFiles} arquivo(s) e ${purgedSnapshots} snapshot(s) expurgados).`
      );
      writeVault(vault);

      jEntry.state = 'COMMITTED';
      jEntry.updatedAt = new Date().toISOString();
      writeZeroTraceFile(vault.id, 'zero_trace_journal.json', journal);

      // Invalida todas as sessões ativas para este cofre
      for (const [tok, rec] of sessions.entries()) {
        if (rec.vaultId === vault.id) sessions.delete(tok);
      }

      const snapshotsRemaining = body.includeSnapshots ? 0 : existingSnapshotCount;
      const reportBody = {
        reportId: `rep-destroy-${Date.now().toString(36)}`,
        standard: 'NIST SP 800-88 Rev. 2',
        nistMethod: 'Purge',
        scope: 'CHAVES_COFRE',
        outcomeStatus: snapshotsRemaining > 0 ? 'CONCLUIDO_COM_RESSALVAS' : 'COMPROVADO_CRIPTOGRAFICAMENTE',
        proven: true,
        vaultId: vault.id,
        vaultName: vault.name,
        targetIdentifier: vault.id,
        targetDescription: `Chaveiro completo (${purgedFiles} arquivo(s) expurgados)`,
        executedAt: new Date().toISOString(),
        adminAuthorizationVerified: true,
        explicitConfirmationVerified: true,
        stepsExecuted: [
          'Re-autenticação administrativa Argon2id verificada.',
          'Confirmação explícita validada.',
          `${purgedFiles} contêiner(es) cifrados (.qbin) DEK+ML-KEM sobrescritos e removidos.`,
          'passwordWrappedVaultKey, encryptedKeyring e encryptedMetadata destruídos no servidor.',
          body.includeSnapshots
            ? `${purgedSnapshots} snapshot(s) do servidor removidos.`
            : 'Snapshots do servidor preservados conforme opção do operador.',
          'Sessões ativas revogadas.',
        ],
        unverifiedOrBlockedFactors: [
          'Cópias .cofre.json previamente exportadas para dispositivos externos não podem ser alcançadas por este servidor.',
          'Blocos remapeados históricos de SSD físico dependem do sigilo prévio das chaves agora destruídas.',
        ],
        residualExposure: {
          remappedAndOverprovisionedBlocks:
            'Blocos remapeados e over-provisioning são inacessíveis ao SO; com a destruição de todas as DEKs e do chaveiro, dados residuais permanecem criptograficamente irrecuperáveis.',
          backupsAndSnapshotsCount: snapshotsRemaining,
          externalBackupsWarning:
            snapshotsRemaining > 0
              ? `Restaram ${snapshotsRemaining} snapshot(s) no servidor (ilegíveis sem as chaves, mas ainda presentes em disco).`
              : 'Nenhum snapshot restante no servidor; backups externos baixados anteriormente não são verificáveis remotamente.',
          shamirSharesWarning:
            'Fragmentos Shamir offline não conseguem recuperar o cofre após a destruição do chaveiro no servidor.',
          ssdOverwriteRejected: true,
        },
        journalId,
      };

      const reportSha256 = sha256HexServer(JSON.stringify(reportBody));
      const report = {
        ...reportBody,
        reportSha256,
        signatureB64: 'VAULT_KEYS_DESTROYED',
      };

      const reports = readZeroTraceFile<Array<Record<string, unknown>>>(vault.id, 'zero_trace_reports.json', []);
      reports.unshift(report);
      writeZeroTraceFile(vault.id, 'zero_trace_reports.json', reports);

      res.json({ destroyed: true, report });
    } catch (err) {
      res.status(400).json({ error: (err as Error).message });
    }
  });

  app.post('/api/vaults/:id/zero-trace/device-sanitize', requireVaultSession, (req: Request, res: Response) => {
    try {
      const vault = readVault(req.params.id);
      const body = (req.body ?? {}) as {
        deviceId?: string;
        operation?: 'CRYPTOGRAPHIC_ERASE' | 'NVME_SANITIZE' | 'ATA_SANITIZE' | 'ATA_SECURE_ERASE';
        challengeId?: string;
        powNonce?: string;
        authSignatureB64?: string;
        legacyChallengeProofHex?: string;
        authProofHex?: string;
        confirmationPhrase?: string;
      };

      if (!body.deviceId || !body.operation) {
        res.status(400).json({ error: 'Dispositivo e operação obrigatórios.' });
        return;
      }

      const ch = consumeSingleUseChallengeForVault(req, vault, body.challengeId, body.powNonce, res);
      if (!ch) return;
      if (verifyUnlockOrAdminProof(vault, ch, body) !== 'ok') {
        recordProgressiveAuthFailure(req, vault.id);
        res.status(403).json({ error: 'Autorização administrativa negada: senha mestra incorreta.' });
        return;
      }

      const expectedPhrase = `SANITIZAR-${body.deviceId}`;
      if (body.confirmationPhrase !== expectedPhrase) {
        res.status(400).json({
          error: `Confirmação explícita obrigatória. Digite exatamente "${expectedPhrase}".`,
        });
        return;
      }

      const inspection = inspectHostStorageDevices();
      const device = (inspection.devices as Array<Record<string, unknown>>).find(
        (d) => d.id === body.deviceId
      );
      if (!device) {
        res.status(404).json({ error: 'Dispositivo não encontrado na inspeção atual do host.' });
        return;
      }

      const nonProvable = (device.nonProvableReasons as string[]) ?? [];
      const caps = (device.capabilities as Array<Record<string, unknown>>) ?? [];
      const selectedCap = caps.find((c) => c.operation === body.operation);
      const blockingReasons = [...nonProvable];
      if (selectedCap && selectedCap.supportStatus !== 'SUPORTADO') {
        const r = String(selectedCap.reason || '');
        if (r && !blockingReasons.includes(r)) blockingReasons.push(r);
      }
      if (blockingReasons.length === 0) {
        blockingReasons.push(
          'Comando físico destrutivo de bloco não executado automaticamente em ambiente web gerenciado sem confirmação de janela de manutenção offline.'
        );
      }

      const existingSnapCount = Array.isArray(vault.sealedSnapshots)
        ? vault.sealedSnapshots.length
        : Array.isArray(vault.snapshots)
        ? vault.snapshots.length
        : 0;

      const reportId = `rep-dev-${Date.now().toString(36)}`;
      const journalId = `jr-dev-${Date.now().toString(36)}`;
      const reportBody = {
        reportId,
        standard: 'NIST SP 800-88 Rev. 2',
        nistMethod: 'Purge',
        scope: 'UNIDADE_FISICA',
        outcomeStatus: 'NAO_COMPROVADO',
        proven: false,
        vaultId: vault.id,
        vaultName: vault.name,
        targetIdentifier: String(device.devicePath),
        targetDescription: `${String(device.model)} (${String(device.mediaKind)}) — ${body.operation}`,
        executedAt: new Date().toISOString(),
        adminAuthorizationVerified: true,
        explicitConfirmationVerified: true,
        stepsExecuted: [
          'Inspeção real de /sys/block e /proc/mounts concluída.',
          'Autorização administrativa verificada.',
          'Bloqueio preventivo aplicado: nenhuma gravação destrutiva de bloco foi executada.',
        ],
        unverifiedOrBlockedFactors: blockingReasons,
        residualExposure: {
          remappedAndOverprovisionedBlocks:
            'Sem execução e verificação do comando de firmware NVMe/ATA Sanitize pelo controlador, não é possível comprovar eliminação em blocos remapeados, over-provisioning ou HPA/DCO.',
          backupsAndSnapshotsCount: existingSnapCount,
          externalBackupsWarning:
            'Qualquer dado previamente copiado do dispositivo para snapshots ou mídias externas requer sanitização independente.',
          shamirSharesWarning: 'Fragmentos Shamir não são afetados por inspeção de dispositivo.',
          ssdOverwriteRejected: true,
        },
        journalId,
      };

      const reportSha256 = sha256HexServer(JSON.stringify(reportBody));
      const report = {
        ...reportBody,
        reportSha256,
        signatureB64: 'VAULT_KEYS_DESTROYED',
      };

      const reports = readZeroTraceFile<Array<Record<string, unknown>>>(vault.id, 'zero_trace_reports.json', []);
      reports.unshift(sealJsonServerPqc(report, vault.kemPublicKeyB64, 'COFRE-ZT-REPORT-v2'));
      writeZeroTraceFile(vault.id, 'zero_trace_reports.json', reports);

      appendServerAuditEvent(
        vault,
        'CHAVES_ROTACIONADAS',
        'Quantum Zero Trace',
        `Avaliação/bloqueio de sanitização de unidade ${String(device.devicePath)} (${body.operation}): resultado NÃO COMPROVADO.`
      );
      writeVault(vault);

      res.json({ executed: false, report, envelope: sanitizeVaultForClient(vault) });
    } catch (err) {
      res.status(400).json({ error: (err as Error).message });
    }
  });

  app.post('/api/vaults/:id/zero-trace/journal-recover', requireVaultSession, (req: Request, res: Response) => {
    try {
      const vault = readVault(req.params.id);
      const journal = readZeroTraceFile<Array<Record<string, unknown>>>(vault.id, 'zero_trace_journal.json', []);
      let recoveredCount = 0;

      for (const entry of journal) {
        if (entry.state === 'PENDING' || entry.state === 'KEYS_DESTROYED' || entry.state === 'STORAGE_PURGED') {
          if (entry.scope === 'ARQUIVO_INDIVIDUAL' && typeof entry.targetId === 'string' && SAFE_ID_RE.test(entry.targetId)) {
            const fp = resolveVaultFileReadPath(vault.id, entry.targetId);
            if (fp) cryptographicPurgeFileOnDisk(fp);
          }
          entry.state = 'RECOVERED';
          entry.updatedAt = new Date().toISOString();
          recoveredCount += 1;
        }
      }

      writeZeroTraceFile(vault.id, 'zero_trace_journal.json', journal);
      res.json({ recoveredCount, journal });
    } catch (err) {
      res.status(400).json({ error: (err as Error).message });
    }
  });

  app.put('/api/vaults/:id/zero-trace/defense-policy', requireVaultSession, (req: Request, res: Response) => {
    try {
      const vault = readVault(req.params.id);
      const body = req.body as {
        policy?: Partial<NonNullable<StoredVaultEnvelope['defensePolicy']>>;
        auditEntry?: StoredAuditEntry;
      };
      if (!body.policy || !body.auditEntry) {
        res.status(400).json({ error: 'Política e registro de auditoria obrigatórios.' });
        return;
      }
      verifyAndAppendClientAuditEntry(vault, body.auditEntry);

      const current = vault.defensePolicy ?? getDefaultDefensePolicy(vault.createdAt);
      const nextMaxAttempts =
        typeof body.policy.maxFailedAttempts === 'number'
          ? Math.max(1, Math.min(10, Math.floor(body.policy.maxFailedAttempts)))
          : current.maxFailedAttempts;
      const nextLockedHours =
        typeof body.policy.lockedInactivityHoursLimit === 'number'
          ? Math.max(0, Math.min(720, Math.floor(body.policy.lockedInactivityHoursLimit)))
          : current.lockedInactivityHoursLimit ?? 24;
      const nextInactivityDays =
        typeof body.policy.inactivityDaysLimit === 'number'
          ? Math.max(0, Math.min(365, Math.floor(body.policy.inactivityDaysLimit)))
          : current.inactivityDaysLimit ?? 0;

      vault.defensePolicy = {
        ...current,
        autoDestroyOnMaxAttempts:
          typeof body.policy.autoDestroyOnMaxAttempts === 'boolean'
            ? body.policy.autoDestroyOnMaxAttempts
            : current.autoDestroyOnMaxAttempts,
        maxFailedAttempts: nextMaxAttempts,
        lockedInactivityHoursLimit: nextLockedHours,
        inactivityDaysLimit: nextInactivityDays,
        autoDestroyOnIntrusion:
          typeof body.policy.autoDestroyOnIntrusion === 'boolean'
            ? body.policy.autoDestroyOnIntrusion
            : current.autoDestroyOnIntrusion ?? true,
        reactiveLayeringEnabled:
          typeof body.policy.reactiveLayeringEnabled === 'boolean'
            ? body.policy.reactiveLayeringEnabled
            : current.reactiveLayeringEnabled,
        wipeWholeVaultOnTrigger:
          typeof body.policy.wipeWholeVaultOnTrigger === 'boolean'
            ? body.policy.wipeWholeVaultOnTrigger
            : current.wipeWholeVaultOnTrigger,
      };
      vault.updatedAt = new Date().toISOString();
      writeVault(vault);

      res.json({ envelope: sanitizeVaultForClient(vault) });
    } catch (err) {
      if (maybeHandleTamperIntrusion(req.params.id, res, err)) return;
      res.status(400).json({ error: (err as Error).message });
    }
  });

  app.put('/api/vaults/:id/zero-trace/duress-password', requireVaultSession, (req: Request, res: Response) => {
    try {
      const vault = readVault(req.params.id);
      const body = (req.body ?? {}) as {
        challengeId?: string;
        powNonce?: string;
        authSignatureB64?: string;
        legacyChallengeProofHex?: string;
        authProofHex?: string;
        duressPublicKeyB64?: string;
        duressAuthProofHex?: string;
        clear?: boolean;
        auditEntry?: StoredAuditEntry;
      };
      if (!body.auditEntry) {
        res.status(400).json({ error: 'Autorização administrativa e auditoria obrigatórias.' });
        return;
      }
      const ch = consumeSingleUseChallengeForVault(req, vault, body.challengeId, body.powNonce, res);
      if (!ch) return;
      if (verifyUnlockOrAdminProof(vault, ch, body) !== 'ok') {
        recordProgressiveAuthFailure(req, vault.id);
        res.status(403).json({ error: 'Senha mestra atual incorreta.' });
        return;
      }

      if (body.clear) {
        delete vault.duressVerifierHash;
        delete vault.duressPublicKeyB64;
      } else if (vault.authPublicKeyB64) {
        if (!body.duressPublicKeyB64 || !isValidBase64ExactLength(body.duressPublicKeyB64, ML_DSA_87_PUBLIC_KEY_BYTES)) {
          securityMetrics.validationRejections += 1;
          res.status(400).json({ error: 'Credencial de coação pós-quântica inválida.' });
          return;
        }
        if (body.duressPublicKeyB64 === vault.authPublicKeyB64) {
          res.status(400).json({ error: 'A senha de coação deve ser distinta da senha mestra.' });
          return;
        }
        vault.duressPublicKeyB64 = body.duressPublicKeyB64;
        delete vault.duressVerifierHash;
      } else {
        if (!body.duressAuthProofHex || !HEX_64_PATTERN.test(body.duressAuthProofHex)) {
          res.status(400).json({ error: 'Senha de coação inválida.' });
          return;
        }
        const computedDuress = sha256HexBytesServer(Buffer.from(body.duressAuthProofHex, 'hex'));
        if (vault.authVerifierHash && timingSafeHexEqual(computedDuress, vault.authVerifierHash)) {
          res.status(400).json({ error: 'A senha de coação deve ser distinta da senha mestra.' });
          return;
        }
        vault.duressVerifierHash = computedDuress;
      }

      verifyAndAppendClientAuditEntry(vault, body.auditEntry);
      vault.updatedAt = new Date().toISOString();
      writeVault(vault);
      res.json({ envelope: sanitizeVaultForClient(vault) });
    } catch (err) {
      if (maybeHandleTamperIntrusion(req.params.id, res, err)) return;
      res.status(400).json({ error: (err as Error).message });
    }
  });

  app.post('/api/vaults/:id/zero-trace/simulate-intrusion', requireVaultSession, (req: Request, res: Response) => {
    try {
      const vault = readVault(req.params.id);
      const added = applyHydraDoubleLayer(vault, 'Teste de defesa Hidra (+2 camadas PQC)');
      if (added > 0) {
        appendServerAuditEvent(
          vault,
          'DEFESA_HIDRA_ATIVADA',
          'QuantumShield',
          `Teste de intrusão acionado: +${added} camadas ML-KEM-1024 + AES-256-GCM aplicadas (total acumulado: ${vault.defensePolicy?.reactiveLayersAdded ?? added}).`
        );
      }
      vault.updatedAt = new Date().toISOString();
      writeVault(vault);
      res.json({
        addedLayers: added,
        totalReactiveLayers: vault.metadataOnionLayers?.length ?? 0,
        envelope: sanitizeVaultForClient(vault),
      });
    } catch (err) {
      res.status(400).json({ error: (err as Error).message });
    }
  });

  app.post('/api/vaults/:id/zero-trace/panic-wipe', requireVaultSession, (req: Request, res: Response) => {
    try {
      const vault = readVault(req.params.id);
      const body = (req.body ?? {}) as {
        challengeId?: string;
        powNonce?: string;
        authSignatureB64?: string;
        legacyChallengeProofHex?: string;
        authProofHex?: string;
        confirmationPhrase?: string;
      };
      const ch = consumeSingleUseChallengeForVault(req, vault, body.challengeId, body.powNonce, res);
      if (!ch) return;
      if (verifyUnlockOrAdminProof(vault, ch, body) !== 'ok') {
        recordProgressiveAuthFailure(req, vault.id);
        res.status(403).json({ error: 'Senha mestra incorreta.' });
        return;
      }
      const expected = `LIMPAR-${vault.id}`;
      if (body.confirmationPhrase !== expected) {
        res.status(400).json({ error: `Digite exatamente "${expected}" para confirmar.` });
        return;
      }

      const removedPaths = wipeVaultCompletelyFromDisk(vault.id);
      res.json({ wiped: true, removedPaths });
    } catch (err) {
      res.status(400).json({ error: (err as Error).message });
    }
  });

  // =========================================================================
  // ESCUDO ANTI-MALWARE, ANTI-RANSOMWARE & GUARDA ANTI-EXFILTRAÇÃO
  // =========================================================================

  app.get('/api/vaults/:id/security/status', requireVaultSession, (req: Request, res: Response) => {
    try {
      const vault = readVault(req.params.id);
      if (!vault.canaryFileName || !vault.diskManifest) {
        writeVault(vault);
      }
      res.json(scanVaultDiskSecurity(vault));
    } catch (err) {
      res.status(400).json({ error: (err as Error).message });
    }
  });

  app.post('/api/vaults/:id/security/scan', requireVaultSession, (req: Request, res: Response) => {
    try {
      const vault = readVault(req.params.id);
      const body = req.body as { auditEntry?: StoredAuditEntry };
      if (!body?.auditEntry) {
        res.status(400).json({ error: 'Registro de auditoria obrigatório para varredura.' });
        return;
      }
      verifyAndAppendClientAuditEntry(vault, body.auditEntry);
      if (!vault.canaryFileName || !vault.diskManifest) {
        writeVault(vault);
      } else {
        // Persiste a nova entrada de auditoria preservando o manifesto existente antes do scan
        const vaultDir = getVaultDir(vault.id);
        atomicWriteFileSync(resolveSafePath(vaultDir, 'meta.qenv'), JSON.stringify(vault, null, 2));
      }

      const status = scanVaultDiskSecurity(vault);
      const checks = [
        {
          id: 'SEC-CANARY',
          label: 'Isca Anti-Ransomware em Disco (.qbin)',
          passed: status.canaryIntact,
          detail: status.canaryIntact
            ? `Canário ${status.canaryFileName} íntegro e sem modificação externa.`
            : `Alerta: isca ${status.canaryFileName} ausente ou alterada externamente!`,
        },
        {
          id: 'SEC-MANIFEST',
          label: 'Integridade SHA-256 dos Contêineres Cifrados',
          passed: status.manifestIntegrityOk,
          detail: status.manifestIntegrityOk
            ? `${status.trackedFilesCount} contêiner(es) cifrado(s) verificados com SHA-256 íntegro.`
            : `Divergência detectada em: ${status.corruptedFiles.join(', ')}`,
        },
        {
          id: 'SEC-ROGUE',
          label: 'Detecção de Arquivos Estranhos / Droppers na Pasta',
          passed: status.rogueFilesFound.length === 0,
          detail:
            status.rogueFilesFound.length === 0
              ? 'Nenhum executável, script ou arquivo estranho na pasta do cofre.'
              : `Arquivos estranhos encontrados: ${status.rogueFilesFound.join(', ')}`,
        },
        {
          id: 'SEC-EXFIL',
          label: 'Guarda Anti-Exfiltração e Cabeçalhos CSP',
          passed: status.exfiltrationGuardActive && status.cspAndHeadersActive,
          detail:
            'Proteção ativa contra extração em massa (>25 leituras/10s), XSS, object-src e vazamento de referrer.',
        },
      ];

      res.json({
        scannedAt: status.lastScanAt,
        overallStatus: checks.every((c) => c.passed) ? 'INTEGRO' : 'ALERTA_AMEACA',
        checks,
        status,
        envelope: sanitizeVaultForClient(vault),
      });
    } catch (err) {
      if (maybeHandleTamperIntrusion(req.params.id, res, err)) return;
      res.status(400).json({ error: (err as Error).message });
    }
  });

  app.post('/api/vaults/:id/security/quarantine-event', requireVaultSession, (req: Request, res: Response) => {
    try {
      const vault = readVault(req.params.id);
      const body = req.body as {
        alert?: Omit<SecurityAlertRecordServer, 'id' | 'timestamp'>;
        auditEntry?: StoredAuditEntry;
      };
      if (!body?.alert || !body?.auditEntry) {
        res.status(400).json({ error: 'Dados de alerta e auditoria obrigatórios.' });
        return;
      }
      verifyAndAppendClientAuditEntry(vault, body.auditEntry);
      pushVaultSecurityAlert(vault.id, {
        category: body.alert.category,
        severity: body.alert.severity,
        summary: String(body.alert.summary || 'Ameaça bloqueada em quarentena').slice(0, 240),
        ruleIds: Array.isArray(body.alert.ruleIds)
          ? body.alert.ruleIds.slice(0, 10).map((r) => String(r).slice(0, 48))
          : [],
      });
      vault.updatedAt = new Date().toISOString();
      writeVault(vault);
      res.json({
        envelope: sanitizeVaultForClient(vault),
        status: scanVaultDiskSecurity(vault),
      });
    } catch (err) {
      if (maybeHandleTamperIntrusion(req.params.id, res, err)) return;
      res.status(400).json({ error: (err as Error).message });
    }
  });

  // Vite em desenvolvimento ou arquivos estáticos em produção
  if (process.env.NODE_ENV !== 'production') {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req: Request, res: Response) => {
      res.sendFile(path.resolve(distDir, 'index.html'));
    });
  }

  sweepExpiredVaults();
  cleanupStaleSecurityMaps();
  setInterval(() => {
    try {
      sweepExpiredVaults();
      cleanupStaleSecurityMaps();
    } catch {
      // ignora erro transitório em varredura periódica
    }
  }, 15_000).unref();

  app.listen(PORT, '0.0.0.0', () => {
    console.log(
      `Cofre Digital ativo em http://0.0.0.0:${PORT}${HTTPS_ENFORCED ? ' (HTTPS estrito ativo)' : ''}`
    );
  });
}

startServer().catch((err) => {
  console.error('Erro fatal ao iniciar servidor Cofre Digital:', err);
  process.exit(1);
});
