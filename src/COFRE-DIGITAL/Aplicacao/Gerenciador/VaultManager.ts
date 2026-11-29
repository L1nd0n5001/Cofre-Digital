import {
  DEFAULT_ARGON2ID_PARAMS,
  deriveVaultMasterMaterial,
  generateArgon2Salt,
  type Argon2idParams,
} from '../../Criptografia/Argon2id';
import { encryptAes256Gcm } from '../../Criptografia/AES256-GCM';
import { getMlKemFingerprint } from '../../Criptografia/ML-KEM-1024';
import { getMlDsaFingerprint, signMlDsa87 } from '../../Criptografia/ML-DSA-87';
import {
  bytesToBase64,
  bytesToHex,
  hexToBytes,
  randomBytes,
  zeroize,
} from '../../Criptografia/utils';
import {
  createSealedKeyring,
  rotateAsymmetricKeys,
  unwrapKeyringWithKek,
  unwrapKeyringWithVaultKey,
} from '../../Chaves/Gerenciador';
import {
  reconstructSecretShamir,
  splitSecretShamir,
  type RecoveryShare,
} from '../../Chaves/Recuperacao';
import {
  openFileHybridPqc,
  rewrapFileDekForRotation,
  sealFileHybridPqc,
  type DecryptedFileResult,
} from '../../Armazenamento/Arquivos';
import {
  createEmptyMetadataCatalog,
  inferFileCategory,
  sealMetadataCatalog,
  unsealMetadataCatalog,
} from '../../Armazenamento/Metadados';
import {
  createSignedAuditEntry,
  GENESIS_AUDIT_HASH,
  verifyAuditLedger,
} from '../../Auditoria';
import {
  createPortableBackupBundle,
  downloadBackupFile,
  verifyPortableBackupBundle,
} from '../../Backup';
import { vaultApi } from './apiClient';
import type {
  AuditEntry,
  AuditVerificationResult,
  EncryptedFilePayload,
  EncryptedVaultEnvelope,
  PortableBackupBundle,
  StoredFileMetadata,
  UnlockedVaultSession,
} from './types';

function makeSafeId(prefix: string): string {
  const rand = bytesToHex(randomBytes(6));
  return `${prefix}-${Date.now().toString(36)}-${rand}`;
}

function getLastAuditHash(auditLog: AuditEntry[]): { seq: number; prevHash: string } {
  if (auditLog.length === 0) {
    return { seq: 1, prevHash: GENESIS_AUDIT_HASH };
  }
  const last = auditLog[auditLog.length - 1];
  return { seq: last.seq + 1, prevHash: last.entryHash };
}

export const VaultManager = {
  async createNewVault(params: {
    name: string;
    masterPassword: string;
    kdfParams?: Argon2idParams;
    recoveryThreshold?: number;
    recoveryTotalShares?: number;
  }): Promise<{
    session: UnlockedVaultSession;
    recoveryShares: RecoveryShare[];
    kdfDurationMs: number;
  }> {
    const vaultId = makeSafeId('cofre');
    const kdfParams = params.kdfParams ?? DEFAULT_ARGON2ID_PARAMS;
    const salt = generateArgon2Salt(16);
    const saltHex = bytesToHex(salt);

    const { kekBytes, authProofBytes, authVerifierHash, durationMs } =
      await deriveVaultMasterMaterial(params.masterPassword, salt, kdfParams);

    const sealed = await createSealedKeyring(vaultId, kekBytes);
    zeroize(kekBytes);
    zeroize(authProofBytes);

    const metadata = createEmptyMetadataCatalog();
    const encryptedMetadata = await sealMetadataCatalog(
      metadata,
      sealed.vaultWrappingKey,
      vaultId
    );

    const initialAudit = await createSignedAuditEntry({
      seq: 1,
      action: 'COFRE_CRIADO',
      actor: 'Proprietário',
      details: `Cofre "${params.name}" inicializado com Argon2id (${kdfParams.memorySizeKiB / 1024} MiB), AES-256-GCM, ML-KEM-1024 e ML-DSA-87.`,
      prevHash: GENESIS_AUDIT_HASH,
      dsaSecretKey: sealed.dsaSecretKey,
    });

    const threshold = params.recoveryThreshold ?? 3;
    const total = params.recoveryTotalShares ?? 5;
    const recoveryShares = await splitSecretShamir(
      sealed.vaultWrappingKey,
      vaultId,
      threshold,
      total
    );

    const recAudit = await createSignedAuditEntry({
      seq: 2,
      action: 'RECUPERACAO_GERADA',
      actor: 'Proprietário',
      details: `Conjunto inicial de recuperação por limiar gerado (${threshold}-de-${total} fragmentos Shamir GF(256)).`,
      prevHash: initialAudit.entryHash,
      dsaSecretKey: sealed.dsaSecretKey,
    });

    const now = new Date().toISOString();
    const envelope: EncryptedVaultEnvelope = {
      id: vaultId,
      name: params.name.trim(),
      createdAt: now,
      updatedAt: now,
      keyVersion: 1,
      kdfParams,
      saltHex,
      authVerifierHash,
      passwordWrappedVaultKey: sealed.passwordWrappedVaultKey,
      encryptedKeyring: sealed.encryptedKeyring,
      kemPublicKeyB64: sealed.keyring.kemPublicKeyB64,
      dsaPublicKeyB64: sealed.keyring.dsaPublicKeyB64,
      kemPublicKeyFingerprint: sealed.kemFingerprint,
      dsaPublicKeyFingerprint: sealed.dsaFingerprint,
      encryptedMetadata,
      auditLog: [initialAudit, recAudit],
      snapshots: [],
    };

    const { sessionToken, envelope: savedEnvelope } = await vaultApi.createVault(envelope);

    const session: UnlockedVaultSession = {
      vaultId,
      vaultName: savedEnvelope.name,
      sessionToken,
      vaultWrappingKey: sealed.vaultWrappingKey,
      keyring: sealed.keyring,
      kemPublicKey: sealed.kemPublicKey,
      kemSecretKey: sealed.kemSecretKey,
      dsaPublicKey: sealed.dsaPublicKey,
      dsaSecretKey: sealed.dsaSecretKey,
      kemFingerprint: sealed.kemFingerprint,
      dsaFingerprint: sealed.dsaFingerprint,
      metadata,
      envelope: savedEnvelope,
    };

    return { session, recoveryShares, kdfDurationMs: durationMs };
  },

  async unlockVault(vaultId: string, masterPassword: string): Promise<{
    session: UnlockedVaultSession;
    kdfDurationMs: number;
  }> {
    const challenge = await vaultApi.requestChallenge(vaultId);
    const salt = hexToBytes(challenge.saltHex);

    const { kekBytes, authProofBytes, durationMs } = await deriveVaultMasterMaterial(
      masterPassword,
      salt,
      challenge.kdfParams
    );

    const authProofHex = bytesToHex(authProofBytes);
    zeroize(authProofBytes);

    let sessionToken = '';
    let envelope: EncryptedVaultEnvelope;
    try {
      const unlocked = await vaultApi.unlockVault(vaultId, authProofHex);
      sessionToken = unlocked.sessionToken;
      envelope = unlocked.envelope;
    } catch (err) {
      zeroize(kekBytes);
      throw err;
    }

    const keys = await unwrapKeyringWithKek(
      vaultId,
      kekBytes,
      envelope.passwordWrappedVaultKey,
      envelope.encryptedKeyring
    );
    zeroize(kekBytes);

    const metadata = await unsealMetadataCatalog(
      envelope.encryptedMetadata,
      keys.vaultWrappingKey
    );

    const { seq, prevHash } = getLastAuditHash(envelope.auditLog);
    const auditEntry = await createSignedAuditEntry({
      seq,
      action: 'SESSAO_DESBLOQUEADA',
      actor: 'Proprietário',
      details: `Sessão autenticada via Argon2id (${durationMs} ms). Metadados e chaveiro decifrados em memória.`,
      prevHash,
      dsaSecretKey: keys.dsaSecretKey,
    });

    const { envelope: updatedEnvelope } = await vaultApi.appendAuditEntry(
      vaultId,
      sessionToken,
      auditEntry
    );

    const session: UnlockedVaultSession = {
      vaultId: updatedEnvelope.id,
      vaultName: updatedEnvelope.name,
      sessionToken,
      vaultWrappingKey: keys.vaultWrappingKey,
      keyring: keys.keyring,
      kemPublicKey: keys.kemPublicKey,
      kemSecretKey: keys.kemSecretKey,
      dsaPublicKey: keys.dsaPublicKey,
      dsaSecretKey: keys.dsaSecretKey,
      kemFingerprint: await getMlKemFingerprint(keys.kemPublicKey),
      dsaFingerprint: await getMlDsaFingerprint(keys.dsaPublicKey),
      metadata,
      envelope: updatedEnvelope,
    };

    return { session, kdfDurationMs: durationMs };
  },

  async recoverWithShamirShares(params: {
    shareTokens: string[];
    newMasterPassword: string;
    kdfParams?: Argon2idParams;
  }): Promise<{
    session: UnlockedVaultSession;
    kdfDurationMs: number;
  }> {
    const { vaultId, secret: recoveredWrappingKey } = await reconstructSecretShamir(
      params.shareTokens
    );

    const challenge = await vaultApi.requestChallenge(vaultId);
    const newKdfParams = params.kdfParams ?? challenge.kdfParams ?? DEFAULT_ARGON2ID_PARAMS;
    const newSalt = generateArgon2Salt(16);
    const newSaltHex = bytesToHex(newSalt);

    const { kekBytes, authProofBytes, authVerifierHash, durationMs } =
      await deriveVaultMasterMaterial(params.newMasterPassword, newSalt, newKdfParams);
    zeroize(authProofBytes);

    const newPasswordWrappedVaultKey = await encryptAes256Gcm(
      recoveredWrappingKey,
      kekBytes,
      `COFRE-WRAP:${vaultId}:recovered`
    );
    zeroize(kekBytes);

    const keys = await unwrapKeyringWithVaultKey(
      recoveredWrappingKey,
      challenge.encryptedKeyring
    );

    const message = `COFRE-RECOVER-v1|${vaultId}|${challenge.nonceB64}|${authVerifierHash}`;
    const signatureB64 = signMlDsa87(message, keys.dsaSecretKey);

    const { sessionToken, envelope } = await vaultApi.recoverVault(vaultId, {
      challengeId: challenge.challengeId,
      newSaltHex,
      newKdfParams,
      newAuthVerifierHash: authVerifierHash,
      newPasswordWrappedVaultKey,
      signatureB64,
    });

    const metadata = await unsealMetadataCatalog(
      envelope.encryptedMetadata,
      recoveredWrappingKey
    );

    const session: UnlockedVaultSession = {
      vaultId: envelope.id,
      vaultName: envelope.name,
      sessionToken,
      vaultWrappingKey: recoveredWrappingKey,
      keyring: keys.keyring,
      kemPublicKey: keys.kemPublicKey,
      kemSecretKey: keys.kemSecretKey,
      dsaPublicKey: keys.dsaPublicKey,
      dsaSecretKey: keys.dsaSecretKey,
      kemFingerprint: await getMlKemFingerprint(keys.kemPublicKey),
      dsaFingerprint: await getMlDsaFingerprint(keys.dsaPublicKey),
      metadata,
      envelope,
    };

    return { session, kdfDurationMs: durationMs };
  },

  async sealAndStoreFile(
    session: UnlockedVaultSession,
    params: {
      name: string;
      mimeType: string;
      plaintext: Uint8Array;
      category?: StoredFileMetadata['category'];
      tags?: string[];
    }
  ): Promise<UnlockedVaultSession> {
    const fileId = makeSafeId('arq');
    const category = params.category ?? inferFileCategory(params.name, params.mimeType);
    const tags = params.tags ?? [];

    const { payload, metadata: fileMeta } = await sealFileHybridPqc({
      fileId,
      vaultId: session.vaultId,
      name: params.name,
      mimeType: params.mimeType,
      category,
      tags,
      plaintext: params.plaintext,
      keyVersion: session.keyring.keyVersion,
      kemPublicKey: session.kemPublicKey,
      dsaSecretKey: session.dsaSecretKey,
    });

    const nextCatalog = {
      ...session.metadata,
      files: [fileMeta, ...session.metadata.files],
    };

    const encryptedMetadata = await sealMetadataCatalog(
      nextCatalog,
      session.vaultWrappingKey,
      session.vaultId
    );

    const { seq, prevHash } = getLastAuditHash(session.envelope.auditLog);
    const auditEntry = await createSignedAuditEntry({
      seq,
      action: 'ARQUIVO_CIFRADO',
      actor: 'Proprietário',
      details: `Arquivo "${params.name}" (${params.plaintext.byteLength} bytes) cifrado com AES-256-GCM, encapsulado com ML-KEM-1024 e assinado com ML-DSA-87.`,
      prevHash,
      dsaSecretKey: session.dsaSecretKey,
    });

    const { envelope } = await vaultApi.uploadEncryptedFile(
      session.vaultId,
      session.sessionToken,
      { payload, encryptedMetadata, auditEntry }
    );

    return {
      ...session,
      metadata: nextCatalog,
      envelope,
    };
  },

  async decryptAndAuditFile(
    session: UnlockedVaultSession,
    fileMeta: StoredFileMetadata
  ): Promise<{
    result: DecryptedFileResult;
    payload: EncryptedFilePayload;
    updatedSession: UnlockedVaultSession;
  }> {
    const { payload } = await vaultApi.getEncryptedFile(
      session.vaultId,
      fileMeta.id,
      session.sessionToken
    );

    const result = await openFileHybridPqc(
      payload,
      session.kemSecretKey,
      session.dsaPublicKey
    );

    const { seq, prevHash } = getLastAuditHash(session.envelope.auditLog);
    const auditEntry = await createSignedAuditEntry({
      seq,
      action: 'ARQUIVO_DECIFRADO',
      actor: 'Proprietário',
      details: `Arquivo "${fileMeta.name}" decifrado em memória. Integridade SHA-256: ${result.integrityValid ? 'OK' : 'FALHA'}. Assinatura ML-DSA-87: ${result.signatureValid ? 'VÁLIDA' : 'INVÁLIDA'}.`,
      prevHash,
      dsaSecretKey: session.dsaSecretKey,
    });

    const { envelope } = await vaultApi.appendAuditEntry(
      session.vaultId,
      session.sessionToken,
      auditEntry
    );

    return {
      result,
      payload,
      updatedSession: {
        ...session,
        envelope,
      },
    };
  },

  async deleteFile(
    session: UnlockedVaultSession,
    fileMeta: StoredFileMetadata
  ): Promise<UnlockedVaultSession> {
    const nextCatalog = {
      ...session.metadata,
      files: session.metadata.files.filter((f) => f.id !== fileMeta.id),
    };
    const encryptedMetadata = await sealMetadataCatalog(
      nextCatalog,
      session.vaultWrappingKey,
      session.vaultId
    );
    const { seq, prevHash } = getLastAuditHash(session.envelope.auditLog);
    const auditEntry = await createSignedAuditEntry({
      seq,
      action: 'ARQUIVO_REMOVIDO',
      actor: 'Proprietário',
      details: `Arquivo "${fileMeta.name}" (${fileMeta.id}) removido permanentemente do cofre.`,
      prevHash,
      dsaSecretKey: session.dsaSecretKey,
    });

    const { envelope } = await vaultApi.deleteEncryptedFile(
      session.vaultId,
      fileMeta.id,
      session.sessionToken,
      { encryptedMetadata, auditEntry }
    );

    return {
      ...session,
      metadata: nextCatalog,
      envelope,
    };
  },

  async rotateVaultKeys(session: UnlockedVaultSession): Promise<UnlockedVaultSession> {
    const { files: currentFiles } = await vaultApi.listEncryptedFiles(
      session.vaultId,
      session.sessionToken
    );

    const rotated = await rotateAsymmetricKeys(
      session.keyring,
      session.vaultWrappingKey
    );

    const rewrappedFiles: EncryptedFilePayload[] = [];
    for (const f of currentFiles) {
      const updated = await rewrapFileDekForRotation(
        f,
        session.kemSecretKey,
        rotated.kemPublicKey,
        rotated.dsaSecretKey,
        rotated.keyring.keyVersion
      );
      rewrappedFiles.push(updated);
    }

    const nextCatalog = {
      ...session.metadata,
      files: session.metadata.files.map((meta) => ({
        ...meta,
        keyVersion: rotated.keyring.keyVersion,
        updatedAt: new Date().toISOString(),
      })),
    };
    const encryptedMetadata = await sealMetadataCatalog(
      nextCatalog,
      session.vaultWrappingKey,
      session.vaultId
    );

    const { seq, prevHash } = getLastAuditHash(session.envelope.auditLog);
    const auditEntry = await createSignedAuditEntry({
      seq,
      action: 'CHAVES_ROTACIONADAS',
      actor: 'Proprietário',
      details: `Chaves ML-KEM-1024 e ML-DSA-87 rotacionadas para versão v${rotated.keyring.keyVersion}. ${rewrappedFiles.length} DEK(s) re-encapsulada(s).`,
      prevHash,
      dsaSecretKey: rotated.dsaSecretKey,
    });

    const { envelope } = await vaultApi.rotateKeyring(
      session.vaultId,
      session.sessionToken,
      {
        keyVersion: rotated.keyring.keyVersion,
        encryptedKeyring: rotated.encryptedKeyring,
        kemPublicKeyB64: rotated.keyring.kemPublicKeyB64,
        dsaPublicKeyB64: rotated.keyring.dsaPublicKeyB64,
        kemPublicKeyFingerprint: rotated.kemFingerprint,
        dsaPublicKeyFingerprint: rotated.dsaFingerprint,
        rewrappedFiles,
        encryptedMetadata,
        auditEntry,
      }
    );

    // Zeroiza chaves antigas
    zeroize(session.kemSecretKey);
    zeroize(session.dsaSecretKey);

    return {
      ...session,
      keyring: rotated.keyring,
      kemPublicKey: rotated.kemPublicKey,
      kemSecretKey: rotated.kemSecretKey,
      dsaPublicKey: rotated.dsaPublicKey,
      dsaSecretKey: rotated.dsaSecretKey,
      kemFingerprint: rotated.kemFingerprint,
      dsaFingerprint: rotated.dsaFingerprint,
      metadata: nextCatalog,
      envelope,
    };
  },

  async generateRecoveryShares(
    session: UnlockedVaultSession,
    threshold: number,
    totalShares: number
  ): Promise<{ shares: RecoveryShare[]; updatedSession: UnlockedVaultSession }> {
    const shares = await splitSecretShamir(
      session.vaultWrappingKey,
      session.vaultId,
      threshold,
      totalShares
    );

    const { seq, prevHash } = getLastAuditHash(session.envelope.auditLog);
    const auditEntry = await createSignedAuditEntry({
      seq,
      action: 'RECUPERACAO_GERADA',
      actor: 'Proprietário',
      details: `Novo conjunto de recuperação por limiar gerado (${threshold}-de-${totalShares} fragmentos Shamir GF(256)).`,
      prevHash,
      dsaSecretKey: session.dsaSecretKey,
    });

    const { envelope } = await vaultApi.appendAuditEntry(
      session.vaultId,
      session.sessionToken,
      auditEntry
    );

    return {
      shares,
      updatedSession: { ...session, envelope },
    };
  },

  async exportBackupAndDownload(session: UnlockedVaultSession): Promise<{
    bundle: PortableBackupBundle;
    sizeBytes: number;
    updatedSession: UnlockedVaultSession;
  }> {
    const { files } = await vaultApi.listEncryptedFiles(
      session.vaultId,
      session.sessionToken
    );
    const bundle = await createPortableBackupBundle(
      session.envelope,
      files,
      session.dsaSecretKey
    );
    const sizeBytes = downloadBackupFile(bundle, session.vaultName);

    const { seq, prevHash } = getLastAuditHash(session.envelope.auditLog);
    const auditEntry = await createSignedAuditEntry({
      seq,
      action: 'BACKUP_EXPORTADO',
      actor: 'Proprietário',
      details: `Arquivo portátil .cofre assinado com ML-DSA-87 exportado (${files.length} arquivo(s), ${sizeBytes} bytes).`,
      prevHash,
      dsaSecretKey: session.dsaSecretKey,
    });
    const { envelope } = await vaultApi.appendAuditEntry(
      session.vaultId,
      session.sessionToken,
      auditEntry
    );

    return {
      bundle,
      sizeBytes,
      updatedSession: { ...session, envelope },
    };
  },

  async createServerSnapshot(
    session: UnlockedVaultSession,
    label: string
  ): Promise<UnlockedVaultSession> {
    const { files } = await vaultApi.listEncryptedFiles(
      session.vaultId,
      session.sessionToken
    );
    const bundle = await createPortableBackupBundle(
      session.envelope,
      files,
      session.dsaSecretKey
    );
    const snapshotId = makeSafeId('snap');
    const { seq, prevHash } = getLastAuditHash(session.envelope.auditLog);
    const auditEntry = await createSignedAuditEntry({
      seq,
      action: 'BACKUP_EXPORTADO',
      actor: 'Proprietário',
      details: `Snapshot cifrado "${label}" gravado no repositório do servidor (${files.length} arquivo(s)).`,
      prevHash,
      dsaSecretKey: session.dsaSecretKey,
    });

    const { envelope } = await vaultApi.createSnapshot(
      session.vaultId,
      session.sessionToken,
      { snapshotId, label, bundle, auditEntry }
    );

    return { ...session, envelope };
  },

  async verifyAudit(session: UnlockedVaultSession): Promise<AuditVerificationResult> {
    return verifyAuditLedger(session.envelope.auditLog, session.dsaPublicKey);
  },

  async importAndVerifyBackupFile(rawText: string) {
    const verified = await verifyPortableBackupBundle(rawText);
    if (!verified.hashValid || !verified.signatureValid) {
      throw new Error(
        'Backup rejeitado: falha na verificação SHA-256 ou na assinatura ML-DSA-87.'
      );
    }
    return vaultApi.importBackup(verified.bundle);
  },

  lockSession(session: UnlockedVaultSession | null): void {
    if (!session) return;
    zeroize(session.vaultWrappingKey);
    zeroize(session.kemSecretKey);
    zeroize(session.dsaSecretKey);
  },
};

export { unwrapKeyringWithVaultKey, signMlDsa87, bytesToBase64 };
