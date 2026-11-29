import type {
  AuditEntry,
  BackupSnapshotMeta,
  EncryptedFilePayload,
  EncryptedVaultEnvelope,
  PortableBackupBundle,
  VaultPublicSummary,
} from './types';
import type { AesGcmEnvelope } from '../../Criptografia/AES256-GCM';
import type { Argon2idParams } from '../../Criptografia/Argon2id';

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
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error((data as { error?: string }).error || `Erro HTTP ${res.status}`);
  }
  return data as T;
}

export const vaultApi = {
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
    saltHex: string;
    kdfParams: Argon2idParams;
    encryptedKeyring: AesGcmEnvelope;
  }> {
    return requestJson(`/api/vaults/${encodeURIComponent(vaultId)}/challenge`, {
      method: 'POST',
    });
  },

  unlockVault(vaultId: string, authProofHex: string): Promise<{
    sessionToken: string;
    envelope: EncryptedVaultEnvelope;
  }> {
    return requestJson(`/api/vaults/${encodeURIComponent(vaultId)}/unlock`, {
      method: 'POST',
      body: JSON.stringify({ authProofHex }),
    });
  },

  recoverVault(
    vaultId: string,
    payload: {
      challengeId: string;
      newSaltHex: string;
      newKdfParams: Argon2idParams;
      newAuthVerifierHash: string;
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
  ): Promise<{ files: EncryptedFilePayload[] }> {
    return requestJson(`/api/vaults/${encodeURIComponent(vaultId)}/files`, {}, sessionToken);
  },

  getEncryptedFile(
    vaultId: string,
    fileId: string,
    sessionToken: string
  ): Promise<{ payload: EncryptedFilePayload }> {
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
      payload: EncryptedFilePayload;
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
      rewrappedFiles: EncryptedFilePayload[];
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
  ): Promise<{ bundle: PortableBackupBundle }> {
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
};
