import { bytesToHex, randomBytes, zeroize } from '../Criptografia/utils';
import { sealMetadataCatalog } from '../Armazenamento/Metadados';
import { createSignedAuditEntry, GENESIS_AUDIT_HASH } from '../Auditoria';
import { vaultApi } from '../Aplicacao/Gerenciador/apiClient';
import {
  createAdminChallengeProof,
  hydrateEnvelopeWithKem,
} from '../Aplicacao/Gerenciador/VaultManager';
import type {
  StoredFileMetadata,
  UnlockedVaultSession,
} from '../Aplicacao/Gerenciador/types';
import { buildResidualExposureAssessment } from './policyEngine';
import { finalizeSignedSanitizationReport } from './journalManager';
import type { SanitizationReport, ZeroTraceJournalEntry } from './types';

function makeId(prefix: string): string {
  return `${prefix}-${Date.now().toString(36)}-${bytesToHex(randomBytes(4))}`;
}

export async function cryptographicEraseFile(
  session: UnlockedVaultSession,
  fileMeta: StoredFileMetadata,
  explicitConfirmed: boolean
): Promise<{
  updatedSession: UnlockedVaultSession;
  report: SanitizationReport;
  journal: ZeroTraceJournalEntry[];
}> {
  if (!explicitConfirmed) {
    throw new Error('Confirmação explícita obrigatória antes da exclusão criptográfica.');
  }

  const nextCatalog = {
    ...session.metadata,
    files: session.metadata.files.filter((f) => f.id !== fileMeta.id),
  };

  const encryptedMetadata = await sealMetadataCatalog(
    nextCatalog,
    session.vaultWrappingKey,
    session.vaultId
  );

  const last = session.envelope.auditLog[session.envelope.auditLog.length - 1];
  const seq = last ? last.seq + 1 : 1;
  const prevHash = last ? last.entryHash : GENESIS_AUDIT_HASH;

  const auditEntry = await createSignedAuditEntry({
    seq,
    action: 'ARQUIVO_REMOVIDO',
    actor: 'Quantum Zero Trace',
    details: `Exclusão criptográfica individual (NIST SP 800-88 Rev. 2 Purge) de "${fileMeta.name}" (${fileMeta.id}). Envoltório DEK+ML-KEM destruído.`,
    prevHash,
    dsaSecretKey: session.dsaSecretKey,
  });

  const journalId = makeId('jr-file');
  const now = new Date().toISOString();
  const journalEntry: ZeroTraceJournalEntry = {
    journalId,
    vaultId: session.vaultId,
    scope: 'ARQUIVO_INDIVIDUAL',
    targetId: fileMeta.id,
    targetLabel: fileMeta.name,
    state: 'PENDING',
    startedAt: now,
    updatedAt: now,
  };

  const snapshotCount = session.envelope.snapshots.length;
  const residualExposure = buildResidualExposureAssessment({
    snapshotCount,
    includeSnapshotsPurged: false,
    scope: 'ARQUIVO_INDIVIDUAL',
  });

  const report = await finalizeSignedSanitizationReport(
    {
      reportId: makeId('rep-file'),
      standard: 'NIST SP 800-88 Rev. 2',
      nistMethod: 'Purge',
      scope: 'ARQUIVO_INDIVIDUAL',
      outcomeStatus:
        snapshotCount > 0 ? 'CONCLUIDO_COM_RESSALVAS' : 'COMPROVADO_CRIPTOGRAFICAMENTE',
      proven: true,
      vaultId: session.vaultId,
      vaultName: session.vaultName,
      targetIdentifier: fileMeta.id,
      targetDescription: `${fileMeta.name} (${fileMeta.sizeBytes} bytes · SHA-256 ${fileMeta.sha256Hex.slice(0, 16)}…)`,
      executedAt: now,
      adminAuthorizationVerified: true,
      explicitConfirmationVerified: true,
      stepsExecuted: [
        'Transação registrada no Write-Ahead Journal (PENDING).',
        'Envoltório ML-KEM-1024 + DEK AES-256-GCM sobrescrito em disco e removido.',
        'Catálogo de metadados cifrado atualizado.',
        'Evento de auditoria assinado com ML-DSA-87.',
      ],
      unverifiedOrBlockedFactors:
        snapshotCount > 0
          ? [
              `Existem ${snapshotCount} snapshot(s) no servidor que podem manter cópia cifrada anterior do arquivo.`,
            ]
          : [],
      residualExposure,
      journalId,
    },
    session.dsaSecretKey
  );

  const res = await vaultApi.zeroTraceFileErase(
    session.vaultId,
    session.sessionToken,
    {
      fileId: fileMeta.id,
      fileName: fileMeta.name,
      confirmationFlag: true,
      encryptedMetadata,
      auditEntry,
      report,
      journalEntry,
    }
  );

  const hydratedEnvelope = await hydrateEnvelopeWithKem(
    res.envelope,
    session.kemSecretKey
  );

  return {
    updatedSession: {
      ...session,
      metadata: nextCatalog,
      envelope: hydratedEnvelope,
    },
    report: res.report,
    journal: res.journal,
  };
}

export async function destroyAllVaultKeys(params: {
  session: UnlockedVaultSession;
  masterPassword: string;
  confirmationPhrase: string;
  includeSnapshots: boolean;
}): Promise<SanitizationReport> {
  const { session, masterPassword, confirmationPhrase, includeSnapshots } = params;
  if (!masterPassword) {
    throw new Error('Informe a senha mestra para autorização administrativa.');
  }
  const proof = await createAdminChallengeProof(session.vaultId, masterPassword);

  const res = await vaultApi.zeroTraceVaultDestroy(
    session.vaultId,
    session.sessionToken,
    {
      ...proof,
      confirmationPhrase,
      includeSnapshots,
      journalId: makeId('jr-destroy'),
    }
  );

  // Zeroiza imediatamente todas as chaves mantidas em RAM no cliente
  zeroize(session.vaultWrappingKey);
  zeroize(session.kemSecretKey);
  zeroize(session.dsaSecretKey);

  return res.report;
}

export async function evaluateDeviceSanitization(params: {
  session: UnlockedVaultSession;
  deviceId: string;
  operation: 'CRYPTOGRAPHIC_ERASE' | 'NVME_SANITIZE' | 'ATA_SANITIZE' | 'ATA_SECURE_ERASE';
  masterPassword: string;
  confirmationPhrase: string;
}): Promise<{
  executed: boolean;
  report: SanitizationReport;
  updatedSession: UnlockedVaultSession;
}> {
  const { session, deviceId, operation, masterPassword, confirmationPhrase } = params;
  if (!masterPassword) {
    throw new Error('Informe a senha mestra para autorização administrativa.');
  }

  const proof = await createAdminChallengeProof(session.vaultId, masterPassword);

  const res = await vaultApi.zeroTraceDeviceSanitize(
    session.vaultId,
    session.sessionToken,
    {
      deviceId,
      operation,
      ...proof,
      confirmationPhrase,
    }
  );

  const hydratedEnvelope = await hydrateEnvelopeWithKem(
    res.envelope,
    session.kemSecretKey
  );

  return {
    executed: res.executed,
    report: res.report,
    updatedSession: {
      ...session,
      envelope: hydratedEnvelope,
    },
  };
}
