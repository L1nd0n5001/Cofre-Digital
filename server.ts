import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import express, { type NextFunction, type Request, type Response } from 'express';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { createServer as createViteServer } from 'vite';

const PORT = 3000;
const VAULT_ROOT = path.resolve(process.cwd(), 'vault_data');
const SAFE_ID_RE = /^[a-zA-Z0-9_-]{3,64}$/;
const SESSION_TTL_MS = 1000 * 60 * 60 * 4; // 4 horas em memória
const CHALLENGE_TTL_MS = 1000 * 60 * 3; // 3 minutos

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
  authVerifierHash: string;
  passwordWrappedVaultKey: Record<string, unknown>;
  encryptedKeyring: Record<string, unknown>;
  kemPublicKeyB64: string;
  dsaPublicKeyB64: string;
  kemPublicKeyFingerprint: string;
  dsaPublicKeyFingerprint: string;
  encryptedMetadata: Record<string, unknown>;
  auditLog: StoredAuditEntry[];
  snapshots: StoredSnapshotMeta[];
}

const sessions = new Map<string, SessionRecord>();
const challenges = new Map<string, ChallengeRecord>();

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

function getVaultDir(vaultId: string): string {
  const safeId = assertSafeId(vaultId, 'cofre');
  return resolveSafePath(VAULT_ROOT, safeId);
}

function getVaultFile(vaultId: string): string {
  return resolveSafePath(getVaultDir(vaultId), 'vault.json');
}

function readVault(vaultId: string): StoredVaultEnvelope {
  const filePath = getVaultFile(vaultId);
  if (!fs.existsSync(filePath)) {
    throw new Error('Cofre não encontrado.');
  }
  return JSON.parse(fs.readFileSync(filePath, 'utf-8')) as StoredVaultEnvelope;
}

function writeVault(vault: StoredVaultEnvelope): void {
  const vaultDir = getVaultDir(vault.id);
  fs.mkdirSync(resolveSafePath(vaultDir, 'files'), { recursive: true });
  fs.mkdirSync(resolveSafePath(vaultDir, 'snapshots'), { recursive: true });
  fs.writeFileSync(getVaultFile(vault.id), JSON.stringify(vault, null, 2), 'utf-8');
}

function sha256HexServer(input: string): string {
  return crypto.createHash('sha256').update(input, 'utf-8').digest('hex');
}

function sha256HexBytesServer(bytes: Buffer): string {
  return crypto.createHash('sha256').update(bytes).digest('hex');
}

function timingSafeHexEqual(aHex: string, bHex: string): boolean {
  if (!/^[0-9a-fA-F]{64}$/.test(aHex) || !/^[0-9a-fA-F]{64}$/.test(bHex)) {
    return false;
  }
  const a = Buffer.from(aHex, 'hex');
  const b = Buffer.from(bHex, 'hex');
  return a.length === b.length && crypto.timingSafeEqual(a, b);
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

function requireVaultSession(req: Request, res: Response, next: NextFunction): void {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    res.status(401).json({ error: 'Token de sessão ausente.' });
    return;
  }
  const token = authHeader.slice('Bearer '.length).trim();
  const record = sessions.get(token);
  if (!record || record.expiresAt < Date.now()) {
    sessions.delete(token);
    res.status(401).json({ error: 'Sessão expirada ou inválida.' });
    return;
  }
  if (record.vaultId !== req.params.id) {
    res.status(403).json({ error: 'Token não autorizado para este cofre.' });
    return;
  }
  next();
}

function countVaultFiles(vaultId: string): number {
  const filesDir = resolveSafePath(getVaultDir(vaultId), 'files');
  if (!fs.existsSync(filesDir)) return 0;
  return fs.readdirSync(filesDir).filter((f) => f.endsWith('.json')).length;
}

function appendServerAuditEvent(
  vault: StoredVaultEnvelope,
  action: string,
  actor: string,
  details: string
): void {
  const last = vault.auditLog[vault.auditLog.length - 1];
  const prevHash = last
    ? last.entryHash
    : '0000000000000000000000000000000000000000000000000000000000000000';
  const seq = last ? last.seq + 1 : 1;
  const timestamp = new Date().toISOString();
  const payload = JSON.stringify({ seq, timestamp, action, actor, details, prevHash });
  const entryHash = sha256HexServer(payload);

  vault.auditLog.push({
    id: `aud-${seq}-${entryHash.slice(0, 8)}`,
    seq,
    timestamp,
    action,
    actor,
    details,
    prevHash,
    entryHash,
    signatureB64: 'SYSTEM_EVENT',
  });
}

async function startServer(): Promise<void> {
  const app = express();
  app.disable('x-powered-by');
  app.use(express.json({ limit: '50mb' }));

  app.get('/api/health', (_req: Request, res: Response) => {
    res.json({ ok: true, timestamp: new Date().toISOString() });
  });

  // Lista apenas resumos públicos dos cofres (zero segredos)
  app.get('/api/vaults', (_req: Request, res: Response) => {
    try {
      const entries = fs.readdirSync(VAULT_ROOT, { withFileTypes: true });
      const summaries = [];
      for (const entry of entries) {
        if (!entry.isDirectory() || !SAFE_ID_RE.test(entry.name)) continue;
        const vaultFile = resolveSafePath(VAULT_ROOT, entry.name, 'vault.json');
        if (!fs.existsSync(vaultFile)) continue;
        const v = JSON.parse(fs.readFileSync(vaultFile, 'utf-8')) as StoredVaultEnvelope;
        summaries.push({
          id: v.id,
          name: v.name,
          createdAt: v.createdAt,
          updatedAt: v.updatedAt,
          fileCount: countVaultFiles(v.id),
          snapshotCount: Array.isArray(v.snapshots) ? v.snapshots.length : 0,
          kdfParams: v.kdfParams,
          kemPublicKeyFingerprint: v.kemPublicKeyFingerprint,
          dsaPublicKeyFingerprint: v.dsaPublicKeyFingerprint,
          keyVersion: v.keyVersion,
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
      const safeId = assertSafeId(env.id, 'cofre');
      if (fs.existsSync(getVaultFile(safeId))) {
        res.status(409).json({ error: 'Já existe um cofre com este identificador.' });
        return;
      }
      if (!env.name || typeof env.name !== 'string' || !env.authVerifierHash || !env.dsaPublicKeyB64) {
        res.status(400).json({ error: 'Campos obrigatórios do envelope ausentes.' });
        return;
      }

      writeVault(env);
      const sessionToken = issueSession(safeId);
      res.status(201).json({ sessionToken, envelope: env });
    } catch (err) {
      res.status(400).json({ error: (err as Error).message });
    }
  });

  // Importa um backup .cofre após validar assinatura ML-DSA-87 no servidor
  app.post('/api/vaults/import', (req: Request, res: Response) => {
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

      const restoredEnvelope: StoredVaultEnvelope = {
        ...bundle.vaultEnvelope,
        updatedAt: new Date().toISOString(),
        snapshots: [],
      };
      appendServerAuditEvent(
        restoredEnvelope,
        'BACKUP_RESTAURADO',
        'Sistema (Backup)',
        `Cofre restaurado a partir de arquivo .cofre exportado em ${bundle.exportedAt} com ${bundle.files.length} arquivo(s).`
      );
      writeVault(restoredEnvelope);

      const filesDir = resolveSafePath(getVaultDir(targetId), 'files');
      for (const filePayload of bundle.files) {
        const fid = assertSafeId(filePayload.fileId, 'arquivo');
        const filePath = resolveSafePath(filesDir, `${fid}.json`);
        fs.writeFileSync(filePath, JSON.stringify(filePayload, null, 2), 'utf-8');
      }

      res.status(201).json({
        vaultId: targetId,
        name: restoredEnvelope.name,
        restoredFiles: bundle.files.length,
      });
    } catch (err) {
      res.status(400).json({ error: (err as Error).message });
    }
  });

  // Emite desafio criptográfico (nonce) e parâmetros públicos do KDF para desbloqueio
  app.post('/api/vaults/:id/challenge', (req: Request, res: Response) => {
    try {
      const vault = readVault(req.params.id);
      const challengeId = crypto.randomBytes(16).toString('hex');
      const nonceB64 = crypto.randomBytes(32).toString('base64');
      challenges.set(challengeId, {
        id: challengeId,
        vaultId: vault.id,
        nonceB64,
        expiresAt: Date.now() + CHALLENGE_TTL_MS,
      });

      res.json({
        challengeId,
        nonceB64,
        saltHex: vault.saltHex,
        kdfParams: vault.kdfParams,
        encryptedKeyring: vault.encryptedKeyring,
      });
    } catch (err) {
      res.status(404).json({ error: (err as Error).message });
    }
  });

  // Desbloqueia cofre validando o proof derivado da senha mestra (Zero-Knowledge)
  app.post('/api/vaults/:id/unlock', (req: Request, res: Response) => {
    try {
      const vault = readVault(req.params.id);
      const { authProofHex } = req.body as { authProofHex?: string };
      if (!authProofHex || typeof authProofHex !== 'string' || !/^[0-9a-fA-F]{64}$/.test(authProofHex)) {
        res.status(400).json({ error: 'Prova de autenticação inválida.' });
        return;
      }

      const computedHash = sha256HexBytesServer(Buffer.from(authProofHex, 'hex'));
      if (!timingSafeHexEqual(computedHash, vault.authVerifierHash)) {
        appendServerAuditEvent(
          vault,
          'TENTATIVA_SENHA_INVALIDA',
          'Autenticação',
          'Tentativa de desbloqueio rejeitada por senha mestra incorreta.'
        );
        vault.updatedAt = new Date().toISOString();
        writeVault(vault);
        res.status(401).json({ error: 'Senha mestra incorreta.' });
        return;
      }

      const sessionToken = issueSession(vault.id);
      res.json({ sessionToken, envelope: vault });
    } catch (err) {
      res.status(404).json({ error: (err as Error).message });
    }
  });

  // Recuperação por limiar (Shamir): atualiza credencial mestra se assinada com ML-DSA-87 do cofre
  app.post('/api/vaults/:id/recover', (req: Request, res: Response) => {
    try {
      const vault = readVault(req.params.id);
      const body = req.body as {
        challengeId?: string;
        newSaltHex?: string;
        newKdfParams?: StoredVaultEnvelope['kdfParams'];
        newAuthVerifierHash?: string;
        newPasswordWrappedVaultKey?: Record<string, unknown>;
        signatureB64?: string;
      };

      if (!body.challengeId || !body.newSaltHex || !body.newAuthVerifierHash || !body.newPasswordWrappedVaultKey || !body.signatureB64) {
        res.status(400).json({ error: 'Parâmetros de recuperação incompletos.' });
        return;
      }

      const ch = challenges.get(body.challengeId);
      if (!ch || ch.vaultId !== vault.id || ch.expiresAt < Date.now()) {
        res.status(401).json({ error: 'Desafio de recuperação expirado ou inválido.' });
        return;
      }
      challenges.delete(body.challengeId);

      const message = `COFRE-RECOVER-v1|${vault.id}|${ch.nonceB64}|${body.newAuthVerifierHash}`;
      const dsaPub = new Uint8Array(Buffer.from(vault.dsaPublicKeyB64, 'base64'));
      const sigBytes = new Uint8Array(Buffer.from(body.signatureB64, 'base64'));
      const validSig = ml_dsa87.verify(sigBytes, new TextEncoder().encode(message), dsaPub);
      if (!validSig) {
        res.status(403).json({ error: 'Assinatura ML-DSA-87 de recuperação inválida.' });
        return;
      }

      vault.saltHex = body.newSaltHex;
      if (body.newKdfParams) vault.kdfParams = body.newKdfParams;
      vault.authVerifierHash = body.newAuthVerifierHash;
      vault.passwordWrappedVaultKey = body.newPasswordWrappedVaultKey;
      vault.updatedAt = new Date().toISOString();

      appendServerAuditEvent(
        vault,
        'COFRE_RECUPERADO',
        'Recuperação Shamir',
        'Chave mestra redefinida após reconstrução por limiar K-de-N e prova ML-DSA-87.'
      );
      writeVault(vault);

      const sessionToken = issueSession(vault.id);
      res.json({ sessionToken, envelope: vault });
    } catch (err) {
      res.status(400).json({ error: (err as Error).message });
    }
  });

  // Lista todos os arquivos cifrados (para exportação de backup)
  app.get('/api/vaults/:id/files', requireVaultSession, (req: Request, res: Response) => {
    try {
      const filesDir = resolveSafePath(getVaultDir(req.params.id), 'files');
      const files = [];
      if (fs.existsSync(filesDir)) {
        for (const name of fs.readdirSync(filesDir)) {
          if (!name.endsWith('.json')) continue;
          const filePath = resolveSafePath(filesDir, name);
          files.push(JSON.parse(fs.readFileSync(filePath, 'utf-8')));
        }
      }
      res.json({ files });
    } catch (err) {
      res.status(400).json({ error: (err as Error).message });
    }
  });

  // Obtém payload cifrado de um arquivo específico
  app.get('/api/vaults/:id/files/:fileId', requireVaultSession, (req: Request, res: Response) => {
    try {
      const fid = assertSafeId(req.params.fileId, 'arquivo');
      const filePath = resolveSafePath(getVaultDir(req.params.id), 'files', `${fid}.json`);
      if (!fs.existsSync(filePath)) {
        res.status(404).json({ error: 'Arquivo cifrado não encontrado.' });
        return;
      }
      const payload = JSON.parse(fs.readFileSync(filePath, 'utf-8'));
      res.json({ payload });
    } catch (err) {
      res.status(400).json({ error: (err as Error).message });
    }
  });

  // Armazena novo arquivo cifrado + atualiza metadados cifrados + registra auditoria
  app.post('/api/vaults/:id/files', requireVaultSession, (req: Request, res: Response) => {
    try {
      const vault = readVault(req.params.id);
      const { payload, encryptedMetadata, auditEntry } = req.body as {
        payload?: Record<string, unknown> & { fileId: string };
        encryptedMetadata?: Record<string, unknown>;
        auditEntry?: StoredAuditEntry;
      };
      if (!payload || !encryptedMetadata || !auditEntry) {
        res.status(400).json({ error: 'Payload cifrado, metadados e registro de auditoria obrigatórios.' });
        return;
      }

      const fid = assertSafeId(payload.fileId, 'arquivo');
      const filePath = resolveSafePath(getVaultDir(vault.id), 'files', `${fid}.json`);
      fs.writeFileSync(filePath, JSON.stringify(payload, null, 2), 'utf-8');

      vault.encryptedMetadata = encryptedMetadata;
      vault.updatedAt = new Date().toISOString();
      vault.auditLog.push(auditEntry);
      writeVault(vault);

      res.status(201).json({ envelope: vault });
    } catch (err) {
      res.status(400).json({ error: (err as Error).message });
    }
  });

  // Remove arquivo cifrado + atualiza metadados cifrados + registra auditoria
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

      const filePath = resolveSafePath(getVaultDir(vault.id), 'files', `${fid}.json`);
      if (fs.existsSync(filePath)) {
        fs.unlinkSync(filePath);
      }

      vault.encryptedMetadata = encryptedMetadata;
      vault.updatedAt = new Date().toISOString();
      vault.auditLog.push(auditEntry);
      writeVault(vault);

      res.json({ envelope: vault });
    } catch (err) {
      res.status(400).json({ error: (err as Error).message });
    }
  });

  // Rotaciona chaves pós-quânticas e atualiza DEKs re-encapsuladas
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
        rewrappedFiles: Array<Record<string, unknown> & { fileId: string }>;
        encryptedMetadata: Record<string, unknown>;
        auditEntry: StoredAuditEntry;
      };

      const filesDir = resolveSafePath(getVaultDir(vault.id), 'files');
      for (const rf of body.rewrappedFiles ?? []) {
        const fid = assertSafeId(rf.fileId, 'arquivo');
        const fp = resolveSafePath(filesDir, `${fid}.json`);
        fs.writeFileSync(fp, JSON.stringify(rf, null, 2), 'utf-8');
      }

      vault.keyVersion = body.keyVersion;
      vault.encryptedKeyring = body.encryptedKeyring;
      vault.kemPublicKeyB64 = body.kemPublicKeyB64;
      vault.dsaPublicKeyB64 = body.dsaPublicKeyB64;
      vault.kemPublicKeyFingerprint = body.kemPublicKeyFingerprint;
      vault.dsaPublicKeyFingerprint = body.dsaPublicKeyFingerprint;
      vault.encryptedMetadata = body.encryptedMetadata;
      vault.updatedAt = new Date().toISOString();
      vault.auditLog.push(body.auditEntry);
      writeVault(vault);

      res.json({ envelope: vault });
    } catch (err) {
      res.status(400).json({ error: (err as Error).message });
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
      vault.auditLog.push(auditEntry);
      vault.updatedAt = new Date().toISOString();
      writeVault(vault);
      res.json({ envelope: vault });
    } catch (err) {
      res.status(400).json({ error: (err as Error).message });
    }
  });

  // Salva snapshot cifrado no servidor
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
      const rawJson = JSON.stringify(bundle, null, 2);
      const snapPath = resolveSafePath(getVaultDir(vault.id), 'snapshots', `${sid}.json`);
      fs.writeFileSync(snapPath, rawJson, 'utf-8');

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

      vault.snapshots = [meta, ...(vault.snapshots ?? [])];
      vault.auditLog.push(auditEntry);
      vault.updatedAt = new Date().toISOString();
      writeVault(vault);

      res.status(201).json({ envelope: vault, snapshot: meta });
    } catch (err) {
      res.status(400).json({ error: (err as Error).message });
    }
  });

  // Baixa snapshot cifrado salvo no servidor
  app.get('/api/vaults/:id/snapshots/:snapshotId', requireVaultSession, (req: Request, res: Response) => {
    try {
      const sid = assertSafeId(req.params.snapshotId, 'snapshot');
      const snapPath = resolveSafePath(getVaultDir(req.params.id), 'snapshots', `${sid}.json`);
      if (!fs.existsSync(snapPath)) {
        res.status(404).json({ error: 'Snapshot não encontrado.' });
        return;
      }
      const bundle = JSON.parse(fs.readFileSync(snapPath, 'utf-8'));
      res.json({ bundle });
    } catch (err) {
      res.status(400).json({ error: (err as Error).message });
    }
  });

  // Remove um cofre completo
  app.delete('/api/vaults/:id', requireVaultSession, (req: Request, res: Response) => {
    try {
      const dir = getVaultDir(req.params.id);
      if (fs.existsSync(dir)) {
        fs.rmSync(dir, { recursive: true, force: true });
      }
      res.json({ deleted: true });
    } catch (err) {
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

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`Cofre Digital ativo em http://0.0.0.0:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Erro fatal ao iniciar servidor Cofre Digital:', err);
  process.exit(1);
});
