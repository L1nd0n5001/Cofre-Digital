import type {
  AuditEntry,
  BackupSnapshotMeta,
  EncryptedFilePayload,
  EncryptedVaultEnvelope,
  HostInstallationStorageInfo,
  PortableBackupBundle,
  SecurityAlertRecord,
  VaultLockTimerInfo,
  VaultPublicSummary,
  VaultSecurityScanReport,
  VaultSecurityStatus,
} from './types';
import type { AesGcmEnvelope } from '../../Criptografia/AES256-GCM';
import type { Argon2idParams } from '../../Criptografia/Argon2id';
import type { FolderPqcContainer } from '../../Criptografia/QuantumShield';

async function requestJson<T>(
  url: string,
  options: RequestInit = {},
  sessionToken?: string
): Promise<T> {
  const headers = new Headers(options.headers);
  if (!headers.has('Content-Type') && options.body) {
    headers.set('Content-Type', 'application/json');
  }
  if (sessionToken) {
    headers.set('Authorization', `Bearer ${sessionToken}`);
  }

  const res = await fetch(url, { ...options, headers });
  const data = (await res.json().catch(() => ({}))) as {
    error?: string;
    destroyedByDefense?: boolean;
    intrusionDetected?: boolean;
    retryAfterSec?: number;
    lockedUntil?: string;
  };
  if (!res.ok) {
    const err = new Error(data.error || `Erro HTTP ${res.status}`) as Error & {
      status?: number;
      destroyedByDefense?: boolean;
      intrusionDetected?: boolean;
      retryAfterSec?: number;
      lockedUntil?: string;
    };
    err.status = res.status;
    err.destroyedByDefense = Boolean(data.destroyedByDefense);
    err.intrusionDetected = Boolean(data.intrusionDetected);
    const retryHeader = res.headers.get('Retry-After');
    err.retryAfterSec =
      typeof data.retryAfterSec === 'number'
        ? data.retryAfterSec
        : retryHeader
        ? Number.parseInt(retryHeader, 10) || undefined
        : undefined;
    err.lockedUntil = data.lockedUntil;
    throw err;
  }
  return data as T;
}

export const vaultApi = {
  getPublicStorageStatus(): Promise<HostInstallationStorageInfo> {
    return requestJson('/api/storage/status');
  },

  getVaultStorageStatus(
    vaultId: string,
    sessionToken: string
  ): Promise<HostInstallationStorageInfo> {
    return requestJson(`/api/vaults/${encodeURIComponent(vaultId)}/storage`, {}, sessionToken);
  },

  listVaults(): Promise<{ vaults: VaultPublicSummary[] }> {
    return requestJson('/api/vaults');
  },

  createVault(envelope: EncryptedVaultEnvelope): Promise<{
    sessionToken: string;
    envelope: EncryptedVaultEnvelope;
  }> {
    return requestJson('/api/vaults', {
      method: 'POST',
      body: JSON.stringify({ envelope }),
    });
  },

  importBackup(bundle: PortableBackupBundle): Promise<{
    vaultId: string;
    name: string;
    restoredFiles: number;
  }> {
    return requestJson('/api/vaults/import', {
      method: 'POST',
      body: JSON.stringify({ bundle }),
    });
  },

  requestChallenge(vaultId: string): Promise<{
    challengeId: string;
    nonceB64: string;
    powDifficulty: number;
    authMode?: 'pq-challenge-v2' | 'hmac-challenge-v1';
    saltHex: string;
    kdfParams: Argon2idParams;
    encryptedKeyring: AesGcmEnvelope;
    lockTimer?: VaultLockTimerInfo;
    lockedUntil?: string;
  }> {
    return requestJson(`/api/vaults/${encodeURIComponent(vaultId)}/challenge`, {
      method: 'POST',
    });
  },

  lockVault(
    vaultId: string,
    sessionToken: string
  ): Promise<{ locked: boolean; lockTimer: VaultLockTimerInfo }> {
    return requestJson(
      `/api/vaults/${encodeURIComponent(vaultId)}/lock`,
      { method: 'POST', keepalive: true },
      sessionToken
    );
  },

  unlockVault(
    vaultId: string,
    payload: {
      challengeId: string;
      powNonce: string;
      authSignatureB64?: string;
      legacyChallengeProofHex?: string;
      authProofHex?: string;
    }
  ): Promise<{
    sessionToken: string;
    envelope: EncryptedVaultEnvelope;
  }> {
    return requestJson(`/api/vaults/${encodeURIComponent(vaultId)}/unlock`, {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  },

  recoverVault(
    vaultId: string,
    payload: {
      challengeId: string;
      newSaltHex: string;
      newKdfParams: Argon2idParams;
      newAuthPublicKeyB64?: string;
      newAuthVerifierHash?: string;
      newPasswordWrappedVaultKey: AesGcmEnvelope;
      signatureB64: string;
    }
  ): Promise<{ sessionToken: string; envelope: EncryptedVaultEnvelope }> {
    return requestJson(`/api/vaults/${encodeURIComponent(vaultId)}/recover`, {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  },

  listEncryptedFiles(
    vaultId: string,
    sessionToken: string
  ): Promise<{ files: Array<FolderPqcContainer | EncryptedFilePayload> }> {
    return requestJson(`/api/vaults/${encodeURIComponent(vaultId)}/files`, {}, sessionToken);
  },

  getEncryptedFile(
    vaultId: string,
    fileId: string,
    sessionToken: string
  ): Promise<{ payload: FolderPqcContainer | EncryptedFilePayload }> {
    return requestJson(
      `/api/vaults/${encodeURIComponent(vaultId)}/files/${encodeURIComponent(fileId)}`,
      {},
      sessionToken
    );
  },

  uploadEncryptedFile(
    vaultId: string,
    sessionToken: string,
    body: {
      fileId?: string;
      container?: FolderPqcContainer;
      payload?: EncryptedFilePayload;
      encryptedMetadata: AesGcmEnvelope;
      auditEntry: AuditEntry;
    }
  ): Promise<{ envelope: EncryptedVaultEnvelope }> {
    return requestJson(
      `/api/vaults/${encodeURIComponent(vaultId)}/files`,
      {
        method: 'POST',
        body: JSON.stringify(body),
      },
      sessionToken
    );
  },

  initChunkedFile(
    vaultId: string,
    sessionToken: string,
    body: {
      fileId: string;
      chunkCount: number;
      chunkSizeBytes: number;
      totalSizeBytes: number;
    }
  ): Promise<{ initialized: boolean; fileId: string }> {
    return requestJson(
      `/api/vaults/${encodeURIComponent(vaultId)}/files/chunked/init`,
      { method: 'POST', body: JSON.stringify(body) },
      sessionToken
    );
  },

  async uploadFileChunk(
    vaultId: string,
    sessionToken: string,
    fileId: string,
    index: number,
    encryptedChunkBytes: Uint8Array
  ): Promise<{ stored: boolean; index: number; bytes: number }> {
    const res = await fetch(
      `/api/vaults/${encodeURIComponent(vaultId)}/files/chunked/${encodeURIComponent(fileId)}/chunk/${index}`,
      {
        method: 'POST',
        headers: {
          'Content-Type': 'application/octet-stream',
          Authorization: `Bearer ${sessionToken}`,
        },
        body: encryptedChunkBytes.buffer.slice(
          encryptedChunkBytes.byteOffset,
          encryptedChunkBytes.byteOffset + encryptedChunkBytes.byteLength
        ) as ArrayBuffer,
      }
    );
    const data = (await res.json().catch(() => ({}))) as { error?: string; stored?: boolean; index?: number; bytes?: number };
    if (!res.ok) {
      throw new Error(data.error || `Falha ao enviar bloco ${index} (HTTP ${res.status}).`);
    }
    return { stored: Boolean(data.stored), index: data.index ?? index, bytes: data.bytes ?? encryptedChunkBytes.byteLength };
  },

  commitChunkedFile(
    vaultId: string,
    sessionToken: string,
    fileId: string,
    body: {
      manifest: import('../../Armazenamento/Arquivos/chunked').ChunkedFileManifest;
      container: FolderPqcContainer;
      encryptedMetadata: AesGcmEnvelope;
      auditEntry: AuditEntry;
    }
  ): Promise<{ envelope: EncryptedVaultEnvelope }> {
    return requestJson(
      `/api/vaults/${encodeURIComponent(vaultId)}/files/chunked/${encodeURIComponent(fileId)}/commit`,
      { method: 'POST', body: JSON.stringify(body) },
      sessionToken
    );
  },

  async downloadFileChunk(
    vaultId: string,
    sessionToken: string,
    fileId: string,
    index: number
  ): Promise<Uint8Array> {
    const res = await fetch(
      `/api/vaults/${encodeURIComponent(vaultId)}/files/chunked/${encodeURIComponent(fileId)}/chunk/${index}`,
      {
        method: 'GET',
        headers: { Authorization: `Bearer ${sessionToken}` },
      }
    );
    if (!res.ok) {
      const data = (await res.json().catch(() => ({}))) as { error?: string };
      throw new Error(data.error || `Falha ao baixar bloco ${index} (HTTP ${res.status}).`);
    }
    return new Uint8Array(await res.arrayBuffer());
  },

  deleteEncryptedFile(
    vaultId: string,
    fileId: string,
    sessionToken: string,
    body: {
      encryptedMetadata: AesGcmEnvelope;
      auditEntry: AuditEntry;
    }
  ): Promise<{ envelope: EncryptedVaultEnvelope }> {
    return requestJson(
      `/api/vaults/${encodeURIComponent(vaultId)}/files/${encodeURIComponent(fileId)}`,
      {
        method: 'DELETE',
        body: JSON.stringify(body),
      },
      sessionToken
    );
  },

  rotateKeyring(
    vaultId: string,
    sessionToken: string,
    body: {
      keyVersion: number;
      encryptedKeyring: AesGcmEnvelope;
      kemPublicKeyB64: string;
      dsaPublicKeyB64: string;
      kemPublicKeyFingerprint: string;
      dsaPublicKeyFingerprint: string;
      rewrappedFiles: Array<{ fileId: string; container: FolderPqcContainer } | EncryptedFilePayload>;
      reSealedAuditEntries?: FolderPqcContainer[];
      reSealedSnapshots?: FolderPqcContainer[];
      reSealedReports?: FolderPqcContainer[];
      encryptedMetadata: AesGcmEnvelope;
      auditEntry: AuditEntry;
    }
  ): Promise<{ envelope: EncryptedVaultEnvelope }> {
    return requestJson(
      `/api/vaults/${encodeURIComponent(vaultId)}/keyring`,
      {
        method: 'PUT',
        body: JSON.stringify(body),
      },
      sessionToken
    );
  },

  appendAuditEntry(
    vaultId: string,
    sessionToken: string,
    auditEntry: AuditEntry
  ): Promise<{ envelope: EncryptedVaultEnvelope }> {
    return requestJson(
      `/api/vaults/${encodeURIComponent(vaultId)}/audit`,
      {
        method: 'POST',
        body: JSON.stringify({ auditEntry }),
      },
      sessionToken
    );
  },

  createSnapshot(
    vaultId: string,
    sessionToken: string,
    body: {
      snapshotId: string;
      label: string;
      bundle: PortableBackupBundle;
      auditEntry: AuditEntry;
    }
  ): Promise<{ envelope: EncryptedVaultEnvelope; snapshot: BackupSnapshotMeta }> {
    return requestJson(
      `/api/vaults/${encodeURIComponent(vaultId)}/snapshots`,
      {
        method: 'POST',
        body: JSON.stringify(body),
      },
      sessionToken
    );
  },

  downloadSnapshot(
    vaultId: string,
    snapshotId: string,
    sessionToken: string
  ): Promise<{ bundle: FolderPqcContainer | PortableBackupBundle }> {
    return requestJson(
      `/api/vaults/${encodeURIComponent(vaultId)}/snapshots/${encodeURIComponent(snapshotId)}`,
      {},
      sessionToken
    );
  },

  deleteVault(vaultId: string, sessionToken: string): Promise<{ deleted: boolean }> {
    return requestJson(
      `/api/vaults/${encodeURIComponent(vaultId)}`,
      { method: 'DELETE' },
      sessionToken
    );
  },

  getZeroTraceDevices(vaultId: string, sessionToken: string): Promise<import('../../ZeroTrace/types').DeviceInspectionResponse> {
    return requestJson(
      `/api/vaults/${encodeURIComponent(vaultId)}/zero-trace/devices`,
      {},
      sessionToken
    );
  },

  getZeroTraceReports(
    vaultId: string,
    sessionToken: string
  ): Promise<{
    reports: Array<FolderPqcContainer | import('../../ZeroTrace/types').SanitizationReport>;
    journal: import('../../ZeroTrace/types').ZeroTraceJournalEntry[];
  }> {
    return requestJson(
      `/api/vaults/${encodeURIComponent(vaultId)}/zero-trace/reports`,
      {},
      sessionToken
    );
  },

  zeroTraceFileErase(
    vaultId: string,
    sessionToken: string,
    body: {
      fileId: string;
      fileName: string;
      confirmationFlag: boolean;
      encryptedMetadata: AesGcmEnvelope;
      auditEntry: AuditEntry;
      report: import('../../ZeroTrace/types').SanitizationReport;
      journalEntry: import('../../ZeroTrace/types').ZeroTraceJournalEntry;
    }
  ): Promise<{
    envelope: EncryptedVaultEnvelope;
    report: import('../../ZeroTrace/types').SanitizationReport;
    journal: import('../../ZeroTrace/types').ZeroTraceJournalEntry[];
  }> {
    return requestJson(
      `/api/vaults/${encodeURIComponent(vaultId)}/zero-trace/file-erase`,
      { method: 'POST', body: JSON.stringify(body) },
      sessionToken
    );
  },

  zeroTraceVaultDestroy(
    vaultId: string,
    sessionToken: string,
    body: {
      challengeId?: string;
      powNonce?: string;
      authSignatureB64?: string;
      legacyChallengeProofHex?: string;
      authProofHex?: string;
      confirmationPhrase: string;
      includeSnapshots: boolean;
      journalId: string;
    }
  ): Promise<{
    destroyed: boolean;
    report: import('../../ZeroTrace/types').SanitizationReport;
  }> {
    return requestJson(
      `/api/vaults/${encodeURIComponent(vaultId)}/zero-trace/vault-destroy`,
      { method: 'POST', body: JSON.stringify(body) },
      sessionToken
    );
  },

  zeroTraceDeviceSanitize(
    vaultId: string,
    sessionToken: string,
    body: {
      deviceId: string;
      operation: 'CRYPTOGRAPHIC_ERASE' | 'NVME_SANITIZE' | 'ATA_SANITIZE' | 'ATA_SECURE_ERASE';
      challengeId?: string;
      powNonce?: string;
      authSignatureB64?: string;
      legacyChallengeProofHex?: string;
      authProofHex?: string;
      confirmationPhrase: string;
    }
  ): Promise<{
    executed: boolean;
    report: import('../../ZeroTrace/types').SanitizationReport;
    envelope: EncryptedVaultEnvelope;
  }> {
    return requestJson(
      `/api/vaults/${encodeURIComponent(vaultId)}/zero-trace/device-sanitize`,
      { method: 'POST', body: JSON.stringify(body) },
      sessionToken
    );
  },

  zeroTraceRecoverJournal(
    vaultId: string,
    sessionToken: string
  ): Promise<{
    recoveredCount: number;
    journal: import('../../ZeroTrace/types').ZeroTraceJournalEntry[];
  }> {
    return requestJson(
      `/api/vaults/${encodeURIComponent(vaultId)}/zero-trace/journal-recover`,
      { method: 'POST' },
      sessionToken
    );
  },

  updateDefensePolicy(
    vaultId: string,
    sessionToken: string,
    body: {
      policy: Partial<import('./types').VaultDefensePolicy>;
      auditEntry: AuditEntry;
    }
  ): Promise<{ envelope: EncryptedVaultEnvelope }> {
    return requestJson(
      `/api/vaults/${encodeURIComponent(vaultId)}/zero-trace/defense-policy`,
      { method: 'PUT', body: JSON.stringify(body) },
      sessionToken
    );
  },

  simulateIntrusionDefense(
    vaultId: string,
    sessionToken: string
  ): Promise<{
    addedLayers: number;
    totalReactiveLayers: number;
    envelope: EncryptedVaultEnvelope;
  }> {
    return requestJson(
      `/api/vaults/${encodeURIComponent(vaultId)}/zero-trace/simulate-intrusion`,
      { method: 'POST' },
      sessionToken
    );
  },

  panicWipeVault(
    vaultId: string,
    sessionToken: string,
    body: {
      challengeId?: string;
      powNonce?: string;
      authSignatureB64?: string;
      legacyChallengeProofHex?: string;
      authProofHex?: string;
      confirmationPhrase: string;
    }
  ): Promise<{ wiped: boolean; removedPaths: number }> {
    return requestJson(
      `/api/vaults/${encodeURIComponent(vaultId)}/zero-trace/panic-wipe`,
      { method: 'POST', body: JSON.stringify(body) },
      sessionToken
    );
  },

  configureDuressPassword(
    vaultId: string,
    sessionToken: string,
    body: {
      challengeId?: string;
      powNonce?: string;
      authSignatureB64?: string;
      legacyChallengeProofHex?: string;
      authProofHex?: string;
      duressPublicKeyB64?: string;
      duressAuthProofHex?: string;
      clear?: boolean;
      auditEntry: AuditEntry;
    }
  ): Promise<{ envelope: EncryptedVaultEnvelope }> {
    return requestJson(
      `/api/vaults/${encodeURIComponent(vaultId)}/zero-trace/duress-password`,
      { method: 'PUT', body: JSON.stringify(body) },
      sessionToken
    );
  },

  getSecurityStatus(
    vaultId: string,
    sessionToken: string
  ): Promise<VaultSecurityStatus> {
    return requestJson(
      `/api/vaults/${encodeURIComponent(vaultId)}/security/status`,
      {},
      sessionToken
    );
  },

  runSecurityScan(
    vaultId: string,
    sessionToken: string,
    auditEntry: AuditEntry
  ): Promise<VaultSecurityScanReport & { envelope: EncryptedVaultEnvelope }> {
    return requestJson(
      `/api/vaults/${encodeURIComponent(vaultId)}/security/scan`,
      { method: 'POST', body: JSON.stringify({ auditEntry }) },
      sessionToken
    );
  },

  reportQuarantineEvent(
    vaultId: string,
    sessionToken: string,
    body: {
      alert: Omit<SecurityAlertRecord, 'id' | 'timestamp'>;
      auditEntry: AuditEntry;
    }
  ): Promise<{ envelope: EncryptedVaultEnvelope; status: VaultSecurityStatus }> {
    return requestJson(
      `/api/vaults/${encodeURIComponent(vaultId)}/security/quarantine-event`,
      { method: 'POST', body: JSON.stringify(body) },
      sessionToken
    );
  },
};
