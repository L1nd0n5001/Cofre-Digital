import { signMlDsa87, verifyMlDsa87 } from '../Criptografia/ML-DSA-87';
import { sha256Hex } from '../Criptografia/utils';
import type {
  AuditEntry,
  AuditVerificationResult,
} from '../Aplicacao/Gerenciador/types';

export const GENESIS_AUDIT_HASH =
  '0000000000000000000000000000000000000000000000000000000000000000';

function buildEntryHashPayload(
  seq: number,
  timestamp: string,
  action: AuditEntry['action'],
  actor: string,
  details: string,
  prevHash: string
): string {
  return JSON.stringify({ seq, timestamp, action, actor, details, prevHash });
}

export async function createSignedAuditEntry(params: {
  seq: number;
  action: AuditEntry['action'];
  actor: string;
  details: string;
  prevHash: string;
  dsaSecretKey: Uint8Array;
}): Promise<AuditEntry> {
  const timestamp = new Date().toISOString();
  const payload = buildEntryHashPayload(
    params.seq,
    timestamp,
    params.action,
    params.actor,
    params.details,
    params.prevHash
  );
  const entryHash = await sha256Hex(payload);
  const signatureB64 = signMlDsa87(entryHash, params.dsaSecretKey);

  return {
    id: `aud-${params.seq}-${entryHash.slice(0, 8)}`,
    seq: params.seq,
    timestamp,
    action: params.action,
    actor: params.actor,
    details: params.details,
    prevHash: params.prevHash,
    entryHash,
    signatureB64,
  };
}

/**
 * Verifica toda a cadeia SHA-256 e as assinaturas ML-DSA-87 do livro de auditoria.
 * Nota: Eventos gerados pelo servidor sem chave privada do cliente (ex: TENTATIVA_SENHA_INVALIDA)
 * usam assinatura 'SYSTEM_EVENT' e preservam o encadeamento SHA-256.
 */
export async function verifyAuditLedger(
  entries: AuditEntry[],
  dsaPublicKey: Uint8Array
): Promise<AuditVerificationResult> {
  const brokenLinks: number[] = [];
  const invalidSignatures: number[] = [];
  let unsignedSystemEvents = 0;

  let expectedPrevHash = GENESIS_AUDIT_HASH;

  for (const entry of entries) {
    const expectedPayload = buildEntryHashPayload(
      entry.seq,
      entry.timestamp,
      entry.action,
      entry.actor,
      entry.details,
      entry.prevHash
    );
    const recomputedHash = await sha256Hex(expectedPayload);

    if (entry.prevHash !== expectedPrevHash || recomputedHash !== entry.entryHash) {
      brokenLinks.push(entry.seq);
    }

    if (entry.signatureB64 === 'SYSTEM_EVENT') {
      unsignedSystemEvents += 1;
    } else {
      const sigOk = verifyMlDsa87(entry.signatureB64, entry.entryHash, dsaPublicKey);
      if (!sigOk) {
        invalidSignatures.push(entry.seq);
      }
    }

    expectedPrevHash = entry.entryHash;
  }

  return {
    valid: brokenLinks.length === 0 && invalidSignatures.length === 0,
    checkedEntries: entries.length,
    brokenLinks,
    invalidSignatures,
    unsignedSystemEvents,
  };
}
