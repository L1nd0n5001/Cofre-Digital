import {
  computeLegacyBoundChallengeProof,
  DEFAULT_ARGON2ID_PARAMS,
  deriveVaultMasterMaterial,
  generateArgon2Salt,
  signUnlockChallenge,
  type Argon2idParams,
} from '../../Criptografia/Argon2id';
import { encryptAes256Gcm } from '../../Criptografia/AES256-GCM';
import { getMlKemFingerprint } from '../../Criptografia/ML-KEM-1024';
import { getMlDsaFingerprint, signMlDsa87 } from '../../Criptografia/ML-DSA-87';
import {
  openFolderContainerPqc,
  peelReactiveOnionLayers,
  sealFolderContainerPqc,
  solveProofOfWork,
  validateKdfParamsBounds,
  type FolderPqcContainer,
} from '../../Criptografia/QuantumShield';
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
  DEFAULT_CHUNK_SIZE_BYTES,
  openBlobChunkedPqc,
  sealBlobChunkedPqc,
  type ChunkedFileManifest,
} from '../../Armazenamento/Arquivos/chunked';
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
  BackupSnapshotMeta,
  EncryptedFilePayload,
  EncryptedVaultEnvelope,
  PortableBackupBundle,
  SecurityAlertRecord,
  StoredFileMetadata,
  UnlockedVaultSession,
  VaultDefensePolicy,
  VaultSecurityScanReport,
} from './types';
import {
  scanBufferForMalware,
  type MalwareScanReport,
} from '../../Seguranca/MalwareShield';
import type { SanitizationReport } from '../../ZeroTrace/types';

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

export async function hydrateEnvelopeWithKem(
  envelope: EncryptedVaultEnvelope,
  kemSecretKey: Uint8Array
): Promise<EncryptedVaultEnvelope> {
  const auditEntries: AuditEntry[] = Array.isArray(envelope.auditLog) ? [...envelope.auditLog] : [];
  if (Array.isArray(envelope.sealedAuditEntries) && envelope.sealedAuditEntries.length > 0) {
    const seenIds = new Set(auditEntries.map((a) => a.id));
    for (const sealed of envelope.sealedAuditEntries) {
      const { data } = await openFolderContainerPqc<AuditEntry>(sealed, kemSecretKey);
      if (!seenIds.has(data.id)) {
        auditEntries.push(data);
        seenIds.add(data.id);
      }
    }
    auditEntries.sort((a, b) => a.seq - b.seq);
  }

  const snapshots: BackupSnapshotMeta[] = Array.isArray(envelope.snapshots)
    ? [...envelope.snapshots]
    : [];
  if (Array.isArray(envelope.sealedSnapshots) && envelope.sealedSnapshots.length > 0) {
    const seenSnapIds = new Set(snapshots.map((s) => s.id));
    for (const sealed of envelope.sealedSnapshots) {
      const { data } = await openFolderContainerPqc<BackupSnapshotMeta>(sealed, kemSecretKey);
      if (!seenSnapIds.has(data.id)) {
        snapshots.push(data);
        seenSnapIds.add(data.id);
      }
    }
  }

  return {
    ...envelope,
    auditLog: auditEntries,
    snapshots,
  };
}

async function listUnsealedFiles(session: UnlockedVaultSession): Promise<EncryptedFilePayload[]> {
  const { files: rawFiles } = await vaultApi.listEncryptedFiles(
    session.vaultId,
    session.sessionToken
  );
  const unsealed: EncryptedFilePayload[] = [];
  for (const item of rawFiles) {
    const { data } = await openFolderContainerPqc<EncryptedFilePayload>(
      item,
      session.kemSecretKey
    );
    unsealed.push(data);
  }
  return unsealed;
}

export interface ChallengeBoundAdminProof {
  challengeId: string;
  powNonce: string;
  authSignatureB64?: string;
  legacyChallengeProofHex?: string;
}

export async function createAdminChallengeProof(
  vaultId: string,
  masterPassword: string
): Promise<ChallengeBoundAdminProof> {
  const challenge = await vaultApi.requestChallenge(vaultId);
  if (!validateKdfParamsBounds(challenge.kdfParams)) {
    throw new Error('Parâmetros KDF recebidos violam a política mínima de segurança.');
  }
  const salt = hexToBytes(challenge.saltHex);
  const [{ kekBytes, authProofBytes, authSecretKey }, powNonce] = await Promise.all([
    deriveVaultMasterMaterial(masterPassword, salt, challenge.kdfParams),
    solveProofOfWork(challenge.nonceB64, challenge.powDifficulty ?? 0),
  ]);
  zeroize(kekBytes);

  try {
    if (challenge.authMode === 'pq-challenge-v2') {
      const authSignatureB64 = signUnlockChallenge(
        authSecretKey,
        vaultId,
        challenge.challengeId,
        challenge.nonceB64,
        powNonce
      );
      return {
        challengeId: challenge.challengeId,
        powNonce,
        authSignatureB64,
      };
    }

    const legacyChallengeProofHex = await computeLegacyBoundChallengeProof(
      authProofBytes,
      vaultId,
      challenge.challengeId,
      challenge.nonceB64,
      powNonce
    );
    return {
      challengeId: challenge.challengeId,
      powNonce,
      legacyChallengeProofHex,
    };
  } finally {
    zeroize(authSecretKey);
    zeroize(authProofBytes);
  }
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
    if (!validateKdfParamsBounds(kdfParams)) {
      throw new Error('Parâmetros Argon2id fora dos limites criptográficos seguros.');
    }
    const salt = generateArgon2Salt(16);
    const saltHex = bytesToHex(salt);

    const { kekBytes, authProofBytes, authSecretKey, authPublicKeyB64, durationMs } =
      await deriveVaultMasterMaterial(params.masterPassword, salt, kdfParams);

    const sealed = await createSealedKeyring(vaultId, kekBytes);
    zeroize(kekBytes);
    zeroize(authProofBytes);
    zeroize(authSecretKey);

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
      authPublicKeyB64,
      revision: 1,
      passwordWrappedVaultKey: sealed.passwordWrappedVaultKey,
      encryptedKeyring: sealed.encryptedKeyring,
      kemPublicKeyB64: sealed.keyring.kemPublicKeyB64,
      dsaPublicKeyB64: sealed.keyring.dsaPublicKeyB64,
      kemPublicKeyFingerprint: sealed.kemFingerprint,
      dsaPublicKeyFingerprint: sealed.dsaFingerprint,
      encryptedMetadata,
      metadataOnionLayers: [],
      defensePolicy: {
        autoDestroyOnMaxAttempts: true,
        maxFailedAttempts: 3,
        failedAttempts: 0,
        inactivityDaysLimit: 0,
        lockedInactivityHoursLimit: 24,
        lockedAt: null,
        autoDestroyOnIntrusion: true,
        lastSuccessfulUnlockAt: now,
        reactiveLayeringEnabled: true,
        reactiveLayersAdded: 0,
        maxReactiveLayers: 32,
        wipeWholeVaultOnTrigger: true,
      },
      auditLog: [initialAudit, recAudit],
      snapshots: [],
    };

    const { sessionToken, envelope: rawSavedEnvelope } = await vaultApi.createVault(envelope);
    const savedEnvelope = await hydrateEnvelopeWithKem(rawSavedEnvelope, sealed.kemSecretKey);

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
    if (!validateKdfParamsBounds(challenge.kdfParams)) {
      throw new Error('Parâmetros KDF recebidos violam a política mínima de segurança.');
    }
    const salt = hexToBytes(challenge.saltHex);

    const [{ kekBytes, authProofBytes, authSecretKey, durationMs }, powNonce] = await Promise.all([
      deriveVaultMasterMaterial(masterPassword, salt, challenge.kdfParams),
      solveProofOfWork(challenge.nonceB64, challenge.powDifficulty ?? 0),
    ]);

    let unlockBody: {
      challengeId: string;
      powNonce: string;
      authSignatureB64?: string;
      legacyChallengeProofHex?: string;
    };

    try {
      if (challenge.authMode === 'pq-challenge-v2') {
        const authSignatureB64 = signUnlockChallenge(
          authSecretKey,
          vaultId,
          challenge.challengeId,
          challenge.nonceB64,
          powNonce
        );
        unlockBody = {
          challengeId: challenge.challengeId,
          powNonce,
          authSignatureB64,
        };
      } else {
        const legacyChallengeProofHex = await computeLegacyBoundChallengeProof(
          authProofBytes,
          vaultId,
          challenge.challengeId,
          challenge.nonceB64,
          powNonce
        );
        unlockBody = {
          challengeId: challenge.challengeId,
          powNonce,
          legacyChallengeProofHex,
        };
      }
    } finally {
      zeroize(authSecretKey);
      zeroize(authProofBytes);
    }

    let sessionToken = '';
    let envelope: EncryptedVaultEnvelope;
    try {
      const unlocked = await vaultApi.unlockVault(vaultId, unlockBody);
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

    const peeledMetadataEnvelope = await peelReactiveOnionLayers(
      envelope.encryptedMetadata,
      envelope.metadataOnionLayers,
      keys.kemSecretKey
    );

    const metadata = await unsealMetadataCatalog(
      peeledMetadataEnvelope,
      keys.vaultWrappingKey
    );

    const hydratedUnlock = await hydrateEnvelopeWithKem(envelope, keys.kemSecretKey);
    const { seq, prevHash } = getLastAuditHash(hydratedUnlock.auditLog);
    const auditEntry = await createSignedAuditEntry({
      seq,
      action: 'SESSAO_DESBLOQUEADA',
      actor: 'Proprietário',
      details: `Sessão autenticada via Argon2id (${durationMs} ms). Metadados e chaveiro decifrados em memória.`,
      prevHash,
      dsaSecretKey: keys.dsaSecretKey,
    });

    const { envelope: rawUpdatedEnvelope } = await vaultApi.appendAuditEntry(
      vaultId,
      sessionToken,
      auditEntry
    );
    const updatedEnvelope = await hydrateEnvelopeWithKem(rawUpdatedEnvelope, keys.kemSecretKey);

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

    const { kekBytes, authProofBytes, authSecretKey, authPublicKeyB64, authVerifierHash, durationMs } =
      await deriveVaultMasterMaterial(params.newMasterPassword, newSalt, newKdfParams);
    zeroize(authProofBytes);
    zeroize(authSecretKey);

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

    const isPqV2 = challenge.authMode === 'pq-challenge-v2';
    const message = isPqV2
      ? `COFRE-RECOVER-v2|${vaultId}|${challenge.challengeId}|${challenge.nonceB64}|${authPublicKeyB64}`
      : `COFRE-RECOVER-v1|${vaultId}|${challenge.nonceB64}|${authVerifierHash}`;
    const signatureB64 = signMlDsa87(message, keys.dsaSecretKey);

    const { sessionToken, envelope: rawRecovered } = await vaultApi.recoverVault(vaultId, {
      challengeId: challenge.challengeId,
      newSaltHex,
      newKdfParams,
      newAuthPublicKeyB64: authPublicKeyB64,
      ...(isPqV2 ? {} : { newAuthVerifierHash: authVerifierHash }),
      newPasswordWrappedVaultKey,
      signatureB64,
    });
    const envelope = await hydrateEnvelopeWithKem(rawRecovered, keys.kemSecretKey);

    const peeledMetadataEnvelope = await peelReactiveOnionLayers(
      envelope.encryptedMetadata,
      envelope.metadataOnionLayers,
      keys.kemSecretKey
    );

    const metadata = await unsealMetadataCatalog(
      peeledMetadataEnvelope,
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
    const scanReport = await scanBufferForMalware({
      name: params.name,
      mimeType: params.mimeType,
      bytes: params.plaintext,
    });

    if (scanReport.blocked) {
      const ruleIds = scanReport.findings.map((f) => f.ruleId);
      const primaryTitle =
        scanReport.findings[0]?.title || 'Ameaça de malware/código malicioso detectada';
      let updatedSession = session;
      try {
        const { seq, prevHash } = getLastAuditHash(session.envelope.auditLog);
        const blockAudit = await createSignedAuditEntry({
          seq,
          action: 'AMEACA_MALWARE_BLOQUEADA',
          actor: 'Escudo Anti-Malware',
          details: `Arquivo "${params.name}" bloqueado em quarentena antes da cifragem (${primaryTitle}; regras: ${ruleIds.join(', ')}; SHA-256: ${scanReport.sha256Hex.slice(0, 16)}…).`,
          prevHash,
          dsaSecretKey: session.dsaSecretKey,
        });
        const res = await vaultApi.reportQuarantineEvent(
          session.vaultId,
          session.sessionToken,
          {
            alert: {
              category: 'MALWARE_UPLOAD',
              severity: 'CRITICO',
              summary: `Upload malicioso bloqueado: "${params.name}" — ${primaryTitle}`,
              ruleIds,
            },
            auditEntry: blockAudit,
          }
        );
        const hydrated = await hydrateEnvelopeWithKem(res.envelope, session.kemSecretKey);
        updatedSession = { ...session, envelope: hydrated };
      } catch {
        // se registro falhar, ainda bloqueia o arquivo sem gravar nada em disco
      }

      const malwareErr = new Error(
        `BLOQUEADO PELO ESCUDO ANTI-MALWARE: "${params.name}" contém ameaça (${primaryTitle}). Nenhum dado foi gravado no cofre.`
      ) as Error & { malwareReport?: MalwareScanReport; updatedSession?: UnlockedVaultSession };
      malwareErr.malwareReport = scanReport;
      malwareErr.updatedSession = updatedSession;
      throw malwareErr;
    }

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

    const container = await sealFolderContainerPqc(
      payload,
      session.kemPublicKey,
      'COFRE-FOLDER-ITEM-v2'
    );

    const { envelope: rawEnvelope } = await vaultApi.uploadEncryptedFile(
      session.vaultId,
      session.sessionToken,
      { fileId, container, encryptedMetadata, auditEntry }
    );
    const envelope = await hydrateEnvelopeWithKem(rawEnvelope, session.kemSecretKey);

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
    const { payload: rawPayload } = await vaultApi.getEncryptedFile(
      session.vaultId,
      fileMeta.id,
      session.sessionToken
    );

    const { data: payload, peeledLayers } = await openFolderContainerPqc<EncryptedFilePayload>(
      rawPayload,
      session.kemSecretKey
    );

    const opened = await openFileHybridPqc(
      payload,
      session.kemSecretKey,
      session.dsaPublicKey
    );
    const result: DecryptedFileResult = {
      ...opened,
      peeledReactiveLayers: Math.max(opened.peeledReactiveLayers, Math.max(0, peeledLayers - 1)),
    };

    const { seq, prevHash } = getLastAuditHash(session.envelope.auditLog);
    const auditEntry = await createSignedAuditEntry({
      seq,
      action: 'ARQUIVO_DECIFRADO',
      actor: 'Proprietário',
      details: `Arquivo "${fileMeta.name}" decifrado em memória. Integridade SHA-256: ${result.integrityValid ? 'OK' : 'FALHA'}. Assinatura ML-DSA-87: ${result.signatureValid ? 'VÁLIDA' : 'INVÁLIDA'}.`,
      prevHash,
      dsaSecretKey: session.dsaSecretKey,
    });

    const { envelope: rawEnvelope } = await vaultApi.appendAuditEntry(
      session.vaultId,
      session.sessionToken,
      auditEntry
    );
    const envelope = await hydrateEnvelopeWithKem(rawEnvelope, session.kemSecretKey);

    return {
      result,
      payload,
      updatedSession: {
        ...session,
        envelope,
      },
    };
  },

  async sealAndStoreLargeFile(
    session: UnlockedVaultSession,
    params: {
      name: string;
      mimeType: string;
      blob: Blob;
      category?: StoredFileMetadata['category'];
      tags?: string[];
      chunkSizeBytes?: number;
      onProgress?: (completedBlocks: number, totalBlocks: number) => void;
    }
  ): Promise<UnlockedVaultSession> {
    // Escaneia cabeçalho inicial (até 2 MiB) sem carregar o arquivo inteiro na RAM
    const sampleSize = Math.min(params.blob.size, 2 * 1024 * 1024);
    const sampleBytes = new Uint8Array(await params.blob.slice(0, sampleSize).arrayBuffer());
    const scanReport = await scanBufferForMalware({
      name: params.name,
      mimeType: params.mimeType,
      bytes: sampleBytes,
    });
    zeroize(sampleBytes);

    if (scanReport.blocked) {
      const ruleIds = scanReport.findings.map((f) => f.ruleId);
      const primaryTitle =
        scanReport.findings[0]?.title || 'Ameaça de malware/código malicioso detectada';
      let updatedSession = session;
      try {
        const { seq, prevHash } = getLastAuditHash(session.envelope.auditLog);
        const blockAudit = await createSignedAuditEntry({
          seq,
          action: 'AMEACA_MALWARE_BLOQUEADA',
          actor: 'Escudo Anti-Malware',
          details: `Arquivo grande "${params.name}" bloqueado em quarentena antes da cifragem em blocos (${primaryTitle}; regras: ${ruleIds.join(', ')}).`,
          prevHash,
          dsaSecretKey: session.dsaSecretKey,
        });
        const res = await vaultApi.reportQuarantineEvent(
          session.vaultId,
          session.sessionToken,
          {
            alert: {
              category: 'MALWARE_UPLOAD',
              severity: 'CRITICO',
              summary: `Upload malicioso bloqueado: "${params.name}" — ${primaryTitle}`,
              ruleIds,
            },
            auditEntry: blockAudit,
          }
        );
        const hydrated = await hydrateEnvelopeWithKem(res.envelope, session.kemSecretKey);
        updatedSession = { ...session, envelope: hydrated };
      } catch {
        // segue bloqueando sem gravar nenhum bloco
      }
      const malwareErr = new Error(
        `BLOQUEADO PELO ESCUDO ANTI-MALWARE: "${params.name}" contém ameaça (${primaryTitle}). Nenhum bloco foi gravado.`
      ) as Error & { malwareReport?: MalwareScanReport; updatedSession?: UnlockedVaultSession };
      malwareErr.malwareReport = scanReport;
      malwareErr.updatedSession = updatedSession;
      throw malwareErr;
    }

    const fileId = makeSafeId('arq');
    const chunkSizeBytes = params.chunkSizeBytes ?? DEFAULT_CHUNK_SIZE_BYTES;
    const chunkCount = Math.max(1, Math.ceil(params.blob.size / chunkSizeBytes));
    const category = params.category ?? inferFileCategory(params.name, params.mimeType);
    const tags = params.tags ?? [];

    await vaultApi.initChunkedFile(session.vaultId, session.sessionToken, {
      fileId,
      chunkCount,
      chunkSizeBytes,
      totalSizeBytes: params.blob.size,
    });

    const { manifest, metadata: fileMeta } = await sealBlobChunkedPqc({
      fileId,
      vaultId: session.vaultId,
      name: params.name,
      mimeType: params.mimeType,
      category,
      tags,
      blob: params.blob,
      keyVersion: session.keyring.keyVersion,
      kemPublicKey: session.kemPublicKey,
      dsaSecretKey: session.dsaSecretKey,
      chunkSizeBytes,
      onChunkEncrypted: async (index, _total, encryptedChunkBytes) => {
        await vaultApi.uploadFileChunk(
          session.vaultId,
          session.sessionToken,
          fileId,
          index,
          encryptedChunkBytes
        );
      },
      onProgress: params.onProgress,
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
      details: `Arquivo grande "${params.name}" (${params.blob.size} bytes em ${chunkCount} bloco(s) de ${Math.round(chunkSizeBytes / 1024)} KiB) cifrado com AES-256-GCM, ML-KEM-1024 e ML-DSA-87.`,
      prevHash,
      dsaSecretKey: session.dsaSecretKey,
    });

    const container = await sealFolderContainerPqc(
      manifest,
      session.kemPublicKey,
      'COFRE-FOLDER-CHUNKED-v1'
    );

    const { envelope: rawEnvelope } = await vaultApi.commitChunkedFile(
      session.vaultId,
      session.sessionToken,
      fileId,
      { manifest, container, encryptedMetadata, auditEntry }
    );
    const envelope = await hydrateEnvelopeWithKem(rawEnvelope, session.kemSecretKey);

    return {
      ...session,
      metadata: nextCatalog,
      envelope,
    };
  },

  async decryptLargeFile(
    session: UnlockedVaultSession,
    fileMeta: StoredFileMetadata,
    onProgress?: (completedBlocks: number, totalBlocks: number) => void
  ): Promise<{
    blob: Blob;
    sha256Hex: string;
    integrityValid: boolean;
    signatureValid: boolean;
    updatedSession: UnlockedVaultSession;
  }> {
    const { payload: rawPayload } = await vaultApi.getEncryptedFile(
      session.vaultId,
      fileMeta.id,
      session.sessionToken
    );
    const { data: manifest } = await openFolderContainerPqc<ChunkedFileManifest>(
      rawPayload as FolderPqcContainer | ChunkedFileManifest,
      session.kemSecretKey
    );

    const opened = await openBlobChunkedPqc({
      manifest,
      kemSecretKey: session.kemSecretKey,
      dsaPublicKey: session.dsaPublicKey,
      fetchEncryptedChunk: (index) =>
        vaultApi.downloadFileChunk(session.vaultId, session.sessionToken, fileMeta.id, index),
      onProgress,
    });

    const blobParts: ArrayBuffer[] = opened.plaintextChunks.map(
      (chunk) => chunk.buffer.slice(chunk.byteOffset, chunk.byteOffset + chunk.byteLength) as ArrayBuffer
    );
    const blob = new Blob(blobParts, {
      type: fileMeta.mimeType || 'application/octet-stream',
    });
    for (const chunk of opened.plaintextChunks) {
      zeroize(chunk);
    }

    const { seq, prevHash } = getLastAuditHash(session.envelope.auditLog);
    const auditEntry = await createSignedAuditEntry({
      seq,
      action: 'ARQUIVO_DECIFRADO',
      actor: 'Proprietário',
      details: `Arquivo em blocos "${fileMeta.name}" (${manifest.chunkCount} bloco(s)) decifrado. Integridade SHA-256: ${opened.integrityValid ? 'OK' : 'FALHA'}. ML-DSA-87: ${opened.signatureValid ? 'VÁLIDA' : 'INVÁLIDA'}.`,
      prevHash,
      dsaSecretKey: session.dsaSecretKey,
    });
    const { envelope: rawEnvelope } = await vaultApi.appendAuditEntry(
      session.vaultId,
      session.sessionToken,
      auditEntry
    );
    const envelope = await hydrateEnvelopeWithKem(rawEnvelope, session.kemSecretKey);

    return {
      blob,
      sha256Hex: opened.sha256Hex,
      integrityValid: opened.integrityValid,
      signatureValid: opened.signatureValid,
      updatedSession: { ...session, envelope },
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

    const { envelope: rawEnvelope } = await vaultApi.deleteEncryptedFile(
      session.vaultId,
      fileMeta.id,
      session.sessionToken,
      { encryptedMetadata, auditEntry }
    );
    const envelope = await hydrateEnvelopeWithKem(rawEnvelope, session.kemSecretKey);

    return {
      ...session,
      metadata: nextCatalog,
      envelope,
    };
  },

  async rotateVaultKeys(session: UnlockedVaultSession): Promise<UnlockedVaultSession> {
    const currentFiles = await listUnsealedFiles(session);

    const rotated = await rotateAsymmetricKeys(
      session.keyring,
      session.vaultWrappingKey
    );

    const rewrappedFiles: Array<{ fileId: string; container: FolderPqcContainer }> = [];
    for (const f of currentFiles) {
      const updated = await rewrapFileDekForRotation(
        f,
        session.kemSecretKey,
        rotated.kemPublicKey,
        rotated.dsaSecretKey,
        rotated.keyring.keyVersion
      );
      const container = await sealFolderContainerPqc(
        updated,
        rotated.kemPublicKey,
        'COFRE-FOLDER-ITEM-v2'
      );
      rewrappedFiles.push({ fileId: updated.fileId, container });
    }

    const reSealedAuditEntries: FolderPqcContainer[] = [];
    for (const entry of session.envelope.auditLog) {
      reSealedAuditEntries.push(
        await sealFolderContainerPqc(entry, rotated.kemPublicKey, 'COFRE-AUDIT-v2')
      );
    }

    const reSealedSnapshots: FolderPqcContainer[] = [];
    for (const snap of session.envelope.snapshots) {
      reSealedSnapshots.push(
        await sealFolderContainerPqc(snap, rotated.kemPublicKey, 'COFRE-SNAP-META-v2')
      );
    }

    const { reports: rawReports } = await vaultApi.getZeroTraceReports(
      session.vaultId,
      session.sessionToken
    );
    const reSealedReports: FolderPqcContainer[] = [];
    for (const repItem of rawReports) {
      const { data: rep } = await openFolderContainerPqc<SanitizationReport>(
        repItem,
        session.kemSecretKey
      );
      reSealedReports.push(
        await sealFolderContainerPqc(rep, rotated.kemPublicKey, 'COFRE-ZT-REPORT-v2')
      );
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

    const { envelope: rawEnvelope } = await vaultApi.rotateKeyring(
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
        reSealedAuditEntries,
        reSealedSnapshots,
        reSealedReports,
        encryptedMetadata,
        auditEntry,
      }
    );
    const envelope = await hydrateEnvelopeWithKem(rawEnvelope, rotated.kemSecretKey);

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

    const { envelope: rawEnvelope } = await vaultApi.appendAuditEntry(
      session.vaultId,
      session.sessionToken,
      auditEntry
    );
    const envelope = await hydrateEnvelopeWithKem(rawEnvelope, session.kemSecretKey);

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
    const files = await listUnsealedFiles(session);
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
    const { envelope: rawEnvelope } = await vaultApi.appendAuditEntry(
      session.vaultId,
      session.sessionToken,
      auditEntry
    );
    const envelope = await hydrateEnvelopeWithKem(rawEnvelope, session.kemSecretKey);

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
    const files = await listUnsealedFiles(session);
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

    const { envelope: rawEnvelope } = await vaultApi.createSnapshot(
      session.vaultId,
      session.sessionToken,
      { snapshotId, label, bundle, auditEntry }
    );
    const envelope = await hydrateEnvelopeWithKem(rawEnvelope, session.kemSecretKey);

    return { ...session, envelope };
  },

  async downloadServerSnapshot(
    session: UnlockedVaultSession,
    snapshotId: string
  ): Promise<void> {
    const { bundle: rawBundle } = await vaultApi.downloadSnapshot(
      session.vaultId,
      snapshotId,
      session.sessionToken
    );
    const { data: bundle } = await openFolderContainerPqc<PortableBackupBundle>(
      rawBundle,
      session.kemSecretKey
    );
    downloadBackupFile(bundle, session.vaultName);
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
    const { vaultId, sessionToken } = session;
    zeroize(session.vaultWrappingKey);
    zeroize(session.kemSecretKey);
    zeroize(session.dsaSecretKey);
    if (typeof fetch === 'function' && sessionToken) {
      void vaultApi.lockVault(vaultId, sessionToken).catch(() => {
        // ignora se sessão já tiver sido encerrada ou cofre destruído
      });
    }
  },

  async updateDefensePolicy(
    session: UnlockedVaultSession,
    patch: Partial<VaultDefensePolicy>
  ): Promise<UnlockedVaultSession> {
    const hoursLimit =
      patch.lockedInactivityHoursLimit ??
      session.envelope.defensePolicy?.lockedInactivityHoursLimit ??
      24;
    const maxAttempts =
      patch.maxFailedAttempts ??
      session.envelope.defensePolicy?.maxFailedAttempts ??
      3;
    const { seq, prevHash } = getLastAuditHash(session.envelope.auditLog);
    const auditEntry = await createSignedAuditEntry({
      seq,
      action: 'POLITICA_DEFESA_ATUALIZADA',
      actor: 'Proprietário',
      details: `Política de defesa atualizada: limite ${maxAttempts} tentativa(s), temporizador bloqueado ${hoursLimit}h, anti-invasão imediato ${
        (patch.autoDestroyOnIntrusion ??
          session.envelope.defensePolicy?.autoDestroyOnIntrusion ??
          true)
          ? 'ativo'
          : 'inativo'
      }, Hidra +2 camadas ${
        patch.reactiveLayeringEnabled ??
        session.envelope.defensePolicy?.reactiveLayeringEnabled
          ? 'ativa'
          : 'inativa'
      }.`,
      prevHash,
      dsaSecretKey: session.dsaSecretKey,
    });

    const { envelope: rawEnvelope } = await vaultApi.updateDefensePolicy(
      session.vaultId,
      session.sessionToken,
      { policy: patch, auditEntry }
    );
    const envelope = await hydrateEnvelopeWithKem(rawEnvelope, session.kemSecretKey);

    return { ...session, envelope };
  },

  async simulateIntrusionDefense(session: UnlockedVaultSession): Promise<{
    addedLayers: number;
    totalReactiveLayers: number;
    updatedSession: UnlockedVaultSession;
  }> {
    const res = await vaultApi.simulateIntrusionDefense(
      session.vaultId,
      session.sessionToken
    );
    const envelope = await hydrateEnvelopeWithKem(res.envelope, session.kemSecretKey);
    return {
      addedLayers: res.addedLayers,
      totalReactiveLayers: res.totalReactiveLayers,
      updatedSession: { ...session, envelope },
    };
  },

  async panicWipeDeviceAndVault(
    session: UnlockedVaultSession,
    masterPassword: string,
    confirmationPhrase: string
  ): Promise<{
    removedPaths: number;
    clientTraces: { clearedCaches: number; clearedDatabases: number; clearedStorage: boolean };
  }> {
    if (!masterPassword) {
      throw new Error('Informe a senha mestra para autorização administrativa.');
    }
    const proof = await createAdminChallengeProof(session.vaultId, masterPassword);

    const serverRes = await vaultApi.panicWipeVault(
      session.vaultId,
      session.sessionToken,
      { ...proof, confirmationPhrase }
    );

    const { wipeDeviceClientTraces } = await import('../../Criptografia/QuantumShield');
    const clientTraces = await wipeDeviceClientTraces();
    VaultManager.lockSession(session);

    return {
      removedPaths: serverRes.removedPaths,
      clientTraces,
    };
  },

  async configureDuressPassword(
    session: UnlockedVaultSession,
    masterPassword: string,
    duressPassword: string,
    clear = false
  ): Promise<UnlockedVaultSession> {
    if (!masterPassword) {
      throw new Error('Informe a senha mestra atual para autorizar a operação.');
    }
    if (!clear && duressPassword.length < 8) {
      throw new Error('A senha de coação deve ter pelo menos 8 caracteres.');
    }
    if (!clear && duressPassword === masterPassword) {
      throw new Error('A senha de coação deve ser diferente da senha mestra real.');
    }

    const proof = await createAdminChallengeProof(session.vaultId, masterPassword);

    let duressPublicKeyB64: string | undefined;
    let duressAuthProofHex: string | undefined;
    if (!clear) {
      const salt = hexToBytes(session.envelope.saltHex);
      const duressMat = await deriveVaultMasterMaterial(
        duressPassword,
        salt,
        session.envelope.kdfParams
      );
      zeroize(duressMat.kekBytes);
      zeroize(duressMat.authSecretKey);
      duressPublicKeyB64 = duressMat.authPublicKeyB64;
      duressAuthProofHex = bytesToHex(duressMat.authProofBytes);
      zeroize(duressMat.authProofBytes);
    }

    const { seq, prevHash } = getLastAuditHash(session.envelope.auditLog);
    const auditEntry = await createSignedAuditEntry({
      seq,
      action: 'SENHA_COACAO_CONFIGURADA',
      actor: 'Proprietário',
      details: clear
        ? 'Senha de coação (pânico silencioso) removida do cofre.'
        : 'Senha de coação (pânico silencioso) configurada para autodestruição imediata em caso de coerção.',
      prevHash,
      dsaSecretKey: session.dsaSecretKey,
    });

    const { envelope: rawEnvelope } = await vaultApi.configureDuressPassword(
      session.vaultId,
      session.sessionToken,
      {
        ...proof,
        duressPublicKeyB64,
        duressAuthProofHex: session.envelope.authPublicKeyB64 ? undefined : duressAuthProofHex,
        clear,
        auditEntry,
      }
    );
    const envelope = await hydrateEnvelopeWithKem(rawEnvelope, session.kemSecretKey);

    return { ...session, envelope };
  },

  async runVaultSecurityScan(session: UnlockedVaultSession): Promise<{
    report: VaultSecurityScanReport;
    updatedSession: UnlockedVaultSession;
  }> {
    const { seq, prevHash } = getLastAuditHash(session.envelope.auditLog);
    const auditEntry = await createSignedAuditEntry({
      seq,
      action: 'VARREDURA_SEGURANCA',
      actor: 'Sentinela Anti-Malware',
      details:
        'Varredura de integridade do cofre, verificação de canários anti-ransomware e detecção de arquivos estranhos executada.',
      prevHash,
      dsaSecretKey: session.dsaSecretKey,
    });
    const res = await vaultApi.runSecurityScan(
      session.vaultId,
      session.sessionToken,
      auditEntry
    );
    const envelope = await hydrateEnvelopeWithKem(res.envelope, session.kemSecretKey);
    return {
      report: {
        scannedAt: res.scannedAt,
        overallStatus: res.overallStatus,
        checks: res.checks,
        status: res.status,
      },
      updatedSession: { ...session, envelope },
    };
  },

  async reportRuntimeAnomaly(
    session: UnlockedVaultSession,
    alert: Omit<SecurityAlertRecord, 'id' | 'timestamp'>
  ): Promise<UnlockedVaultSession> {
    const { seq, prevHash } = getLastAuditHash(session.envelope.auditLog);
    const auditEntry = await createSignedAuditEntry({
      seq,
      action: 'AMEACA_MALWARE_BLOQUEADA',
      actor: 'Sentinela de Runtime',
      details: `${alert.summary} (Regras: ${alert.ruleIds.join(', ')})`,
      prevHash,
      dsaSecretKey: session.dsaSecretKey,
    });
    const res = await vaultApi.reportQuarantineEvent(
      session.vaultId,
      session.sessionToken,
      { alert, auditEntry }
    );
    const envelope = await hydrateEnvelopeWithKem(res.envelope, session.kemSecretKey);
    return { ...session, envelope };
  },
};

export { unwrapKeyringWithVaultKey, signMlDsa87, bytesToBase64 };
