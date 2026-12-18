/**
 * Validação rigorosa de schemas, envelopes criptográficos e limites de entrada
 * compartilhada entre servidor e suíte de testes de fuzzing/segurança.
 */

export const SAFE_ID_PATTERN = /^[a-zA-Z0-9_-]{3,64}$/;
export const HEX_64_PATTERN = /^[0-9a-fA-F]{64}$/;
export const HEX_SALT_PATTERN = /^[0-9a-fA-F]{32,128}$/;
export const BASE64_PATTERN = /^[A-Za-z0-9+/]*={0,2}$/;

export const ML_KEM_1024_PUBLIC_KEY_BYTES = 1568;
export const ML_KEM_1024_CIPHERTEXT_BYTES = 1568;
export const ML_DSA_87_PUBLIC_KEY_BYTES = 2592;
export const ML_DSA_87_SIGNATURE_BYTES = 4627;

export const MAX_VAULT_NAME_LEN = 100;
export const MAX_AUDIT_ACTOR_LEN = 80;
export const MAX_AUDIT_DETAILS_LEN = 1024;
export const MAX_AAD_TEXT_LEN = 512;
export const MAX_CHUNK_SIZE_BYTES = 4 * 1024 * 1024; // 4 MiB máx por bloco
export const MIN_CHUNK_SIZE_BYTES = 64 * 1024; // 64 KiB mín por bloco
export const MAX_CHUNK_COUNT = 20_000;

export const ALLOWED_AUDIT_ACTIONS = new Set([
  'COFRE_CRIADO',
  'SESSAO_DESBLOQUEADA',
  'TENTATIVA_SENHA_INVALIDA',
  'DEFESA_HIDRA_ATIVADA',
  'POLITICA_DEFESA_ATUALIZADA',
  'SENHA_COACAO_CONFIGURADA',
  'ARQUIVO_CIFRADO',
  'ARQUIVO_DECIFRADO',
  'ARQUIVO_REMOVIDO',
  'CHAVES_ROTACIONADAS',
  'RECUPERACAO_GERADA',
  'COFRE_RECUPERADO',
  'BACKUP_EXPORTADO',
  'BACKUP_RESTAURADO',
  'SESSAO_BLOQUEADA',
  'AMEACA_MALWARE_BLOQUEADA',
  'VARREDURA_SEGURANCA',
  'ALERTA_EXFILTRACAO',
]);

export function estimateBase64ByteLength(b64: string): number {
  if (typeof b64 !== 'string' || b64.length === 0) return -1;
  const trimmed = b64.trim();
  if (trimmed.length % 4 !== 0 || !BASE64_PATTERN.test(trimmed)) return -1;
  const padding = trimmed.endsWith('==') ? 2 : trimmed.endsWith('=') ? 1 : 0;
  return (trimmed.length * 3) / 4 - padding;
}

export function isValidBase64ExactLength(b64: unknown, expectedBytes: number): boolean {
  if (typeof b64 !== 'string') return false;
  return estimateBase64ByteLength(b64) === expectedBytes;
}

export function isValidIsoTimestamp(value: unknown, maxFutureDriftMs = 5 * 60_000): boolean {
  if (typeof value !== 'string' || value.length < 20 || value.length > 40) return false;
  const parsed = Date.parse(value);
  if (Number.isNaN(parsed)) return false;
  if (parsed > Date.now() + maxFutureDriftMs) return false;
  return true;
}

export function isValidKdfParamsStrict(value: unknown): boolean {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
  const p = value as Record<string, unknown>;
  return (
    typeof p.memorySizeKiB === 'number' &&
    Number.isInteger(p.memorySizeKiB) &&
    p.memorySizeKiB >= 16384 &&
    p.memorySizeKiB <= 262144 &&
    typeof p.iterations === 'number' &&
    Number.isInteger(p.iterations) &&
    p.iterations >= 2 &&
    p.iterations <= 20 &&
    typeof p.parallelism === 'number' &&
    Number.isInteger(p.parallelism) &&
    p.parallelism >= 1 &&
    p.parallelism <= 4 &&
    p.hashLength === 32
  );
}

export function isValidAesGcmEnvelopeStrict(
  value: unknown,
  options?: { allowPurged?: boolean; maxCiphertextBytes?: number }
): boolean {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
  const env = value as Record<string, unknown>;
  if (options?.allowPurged && env.algorithm === 'PURGED') return true;
  if (env.algorithm !== 'AES-256-GCM') return false;

  const ivLen = estimateBase64ByteLength(env.ivB64 as string);
  if (ivLen !== 12) return false; // NIST SP 800-38D: nonce estrito de 96 bits

  const ctLen = estimateBase64ByteLength(env.ciphertextB64 as string);
  if (ctLen < 16) return false; // tag GCM de 128 bits obrigatória
  if (options?.maxCiphertextBytes && ctLen > options.maxCiphertextBytes) return false;

  if (env.aadText !== undefined) {
    if (typeof env.aadText !== 'string' || env.aadText.length > MAX_AAD_TEXT_LEN) return false;
  }
  return true;
}

export function isValidReactiveLayerStrict(value: unknown): boolean {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
  const layer = value as Record<string, unknown>;
  if (typeof layer.layerIndex !== 'number' || !Number.isInteger(layer.layerIndex) || layer.layerIndex < 1) {
    return false;
  }
  if (layer.algorithm !== 'ML-KEM-1024+AES-256-GCM') return false;
  if (!isValidBase64ExactLength(layer.encapsulatedKeyB64, ML_KEM_1024_CIPHERTEXT_BYTES)) return false;
  if (!isValidAesGcmEnvelopeStrict(layer.wrappedLayerKey, { maxCiphertextBytes: 128 })) return false;
  if (!isValidBase64ExactLength(layer.ivB64, 12)) return false;
  if (layer.aadText !== undefined && (typeof layer.aadText !== 'string' || layer.aadText.length > MAX_AAD_TEXT_LEN)) {
    return false;
  }
  return true;
}

export function isValidFolderPqcContainerStrict(value: unknown): boolean {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
  const obj = value as Record<string, unknown>;
  if (obj.v !== 2 || obj.format !== 'COFRE-FOLDER-PQ-v2') return false;
  if (!isValidAesGcmEnvelopeStrict(obj.outerEnvelope)) return false;
  if (!Array.isArray(obj.layers) || obj.layers.length < 1 || obj.layers.length > 64) return false;
  return obj.layers.every((layer) => isValidReactiveLayerStrict(layer));
}

export function validateAuditEntrySchema(value: unknown): { valid: boolean; reason?: string } {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    return { valid: false, reason: 'Registro de auditoria deve ser um objeto JSON válido.' };
  }
  const e = value as Record<string, unknown>;
  if (typeof e.id !== 'string' || !/^aud-\d+-[0-9a-f]{8}$/.test(e.id)) {
    return { valid: false, reason: 'Identificador de auditoria fora do formato esperado.' };
  }
  if (typeof e.seq !== 'number' || !Number.isInteger(e.seq) || e.seq < 1) {
    return { valid: false, reason: 'Número de sequência de auditoria inválido.' };
  }
  if (!isValidIsoTimestamp(e.timestamp)) {
    return { valid: false, reason: 'Timestamp ISO-8601 de auditoria inválido ou no futuro.' };
  }
  if (typeof e.action !== 'string' || !ALLOWED_AUDIT_ACTIONS.has(e.action)) {
    return { valid: false, reason: 'Ação de auditoria não reconhecida pela política.' };
  }
  if (typeof e.actor !== 'string' || e.actor.trim().length === 0 || e.actor.length > MAX_AUDIT_ACTOR_LEN) {
    return { valid: false, reason: 'Ator de auditoria inválido ou excede limite.' };
  }
  if (typeof e.details !== 'string' || e.details.length === 0 || e.details.length > MAX_AUDIT_DETAILS_LEN) {
    return { valid: false, reason: 'Detalhes de auditoria inválidos ou excedem limite.' };
  }
  if (typeof e.prevHash !== 'string' || !HEX_64_PATTERN.test(e.prevHash)) {
    return { valid: false, reason: 'prevHash de auditoria deve ser SHA-256 hexadecimal (64 chars).' };
  }
  if (typeof e.entryHash !== 'string' || !HEX_64_PATTERN.test(e.entryHash)) {
    return { valid: false, reason: 'entryHash de auditoria deve ser SHA-256 hexadecimal (64 chars).' };
  }
  if (typeof e.signatureB64 !== 'string' || e.signatureB64 === 'SYSTEM_EVENT') {
    return { valid: false, reason: 'Assinatura ML-DSA-87 obrigatória para registros enviados pelo cliente.' };
  }
  if (!isValidBase64ExactLength(e.signatureB64, ML_DSA_87_SIGNATURE_BYTES)) {
    return { valid: false, reason: 'Comprimento da assinatura ML-DSA-87 inválido.' };
  }
  return { valid: true };
}

export function validateChunkManifestSchema(value: unknown): { valid: boolean; reason?: string } {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    return { valid: false, reason: 'Manifesto de blocos inválido.' };
  }
  const m = value as Record<string, unknown>;
  if (m.format !== 'COFRE-CHUNKED-PQ-v1') {
    return { valid: false, reason: 'Formato de manifesto em blocos inválido.' };
  }
  if (typeof m.fileId !== 'string' || !SAFE_ID_PATTERN.test(m.fileId)) {
    return { valid: false, reason: 'fileId inválido no manifesto.' };
  }
  if (typeof m.vaultId !== 'string' || !SAFE_ID_PATTERN.test(m.vaultId)) {
    return { valid: false, reason: 'vaultId inválido no manifesto.' };
  }
  if (typeof m.keyVersion !== 'number' || !Number.isInteger(m.keyVersion) || m.keyVersion < 1) {
    return { valid: false, reason: 'keyVersion inválido no manifesto.' };
  }
  if (
    typeof m.chunkSizeBytes !== 'number' ||
    !Number.isInteger(m.chunkSizeBytes) ||
    m.chunkSizeBytes < MIN_CHUNK_SIZE_BYTES ||
    m.chunkSizeBytes > MAX_CHUNK_SIZE_BYTES
  ) {
    return { valid: false, reason: 'chunkSizeBytes fora dos limites permitidos (64 KiB – 4 MiB).' };
  }
  if (
    typeof m.chunkCount !== 'number' ||
    !Number.isInteger(m.chunkCount) ||
    m.chunkCount < 1 ||
    m.chunkCount > MAX_CHUNK_COUNT
  ) {
    return { valid: false, reason: 'chunkCount fora dos limites permitidos.' };
  }
  if (
    typeof m.originalSizeBytes !== 'number' ||
    !Number.isInteger(m.originalSizeBytes) ||
    m.originalSizeBytes < 0 ||
    m.originalSizeBytes > m.chunkCount * m.chunkSizeBytes
  ) {
    return { valid: false, reason: 'originalSizeBytes inconsistente com chunkCount/chunkSizeBytes.' };
  }
  if (!isValidBase64ExactLength(m.noncePrefixB64, 8)) {
    return { valid: false, reason: 'noncePrefixB64 deve possuir exatamente 8 bytes.' };
  }
  if (!isValidBase64ExactLength(m.encapsulatedKeyB64, ML_KEM_1024_CIPHERTEXT_BYTES)) {
    return { valid: false, reason: 'Cápsula ML-KEM-1024 inválida.' };
  }
  if (!isValidAesGcmEnvelopeStrict(m.wrappedDek, { maxCiphertextBytes: 128 })) {
    return { valid: false, reason: 'wrappedDek inválido no manifesto.' };
  }
  if (typeof m.sha256Hex !== 'string' || !HEX_64_PATTERN.test(m.sha256Hex)) {
    return { valid: false, reason: 'sha256Hex inválido no manifesto.' };
  }
  if (!isValidBase64ExactLength(m.signatureB64, ML_DSA_87_SIGNATURE_BYTES)) {
    return { valid: false, reason: 'Assinatura ML-DSA-87 do manifesto inválida.' };
  }
  return { valid: true };
}

export function validateNewVaultEnvelopeSchema(value: unknown): { valid: boolean; reason?: string } {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    return { valid: false, reason: 'Envelope do cofre inválido.' };
  }
  const env = value as Record<string, unknown>;
  if (typeof env.id !== 'string' || !SAFE_ID_PATTERN.test(env.id)) {
    return { valid: false, reason: 'ID do cofre inválido.' };
  }
  if (typeof env.name !== 'string' || env.name.trim().length === 0 || env.name.length > MAX_VAULT_NAME_LEN) {
    return { valid: false, reason: `Nome do cofre deve ter entre 1 e ${MAX_VAULT_NAME_LEN} caracteres.` };
  }
  if (typeof env.saltHex !== 'string' || !HEX_SALT_PATTERN.test(env.saltHex)) {
    return { valid: false, reason: 'Salt Argon2id inválido (esperado hexadecimal 128–512 bits).' };
  }
  if (!isValidKdfParamsStrict(env.kdfParams)) {
    return { valid: false, reason: 'Parâmetros Argon2id fora dos limites criptográficos seguros.' };
  }
  const hasAuthPubKey =
    env.authPublicKeyB64 !== undefined &&
    isValidBase64ExactLength(env.authPublicKeyB64, ML_DSA_87_PUBLIC_KEY_BYTES);
  const hasLegacyVerifier =
    typeof env.authVerifierHash === 'string' && HEX_64_PATTERN.test(env.authVerifierHash);
  if (!hasAuthPubKey && !hasLegacyVerifier) {
    return { valid: false, reason: 'Credencial de autenticação pós-quântica ou verificador inválido.' };
  }
  if (!isValidBase64ExactLength(env.kemPublicKeyB64, ML_KEM_1024_PUBLIC_KEY_BYTES)) {
    return { valid: false, reason: 'Chave pública ML-KEM-1024 inválida.' };
  }
  if (!isValidBase64ExactLength(env.dsaPublicKeyB64, ML_DSA_87_PUBLIC_KEY_BYTES)) {
    return { valid: false, reason: 'Chave pública ML-DSA-87 inválida.' };
  }
  if (!isValidAesGcmEnvelopeStrict(env.passwordWrappedVaultKey, { maxCiphertextBytes: 256 })) {
    return { valid: false, reason: 'Envelope passwordWrappedVaultKey inválido.' };
  }
  if (!isValidAesGcmEnvelopeStrict(env.encryptedKeyring, { maxCiphertextBytes: 64 * 1024 })) {
    return { valid: false, reason: 'Envelope encryptedKeyring inválido.' };
  }
  if (!isValidAesGcmEnvelopeStrict(env.encryptedMetadata, { maxCiphertextBytes: 16 * 1024 * 1024 })) {
    return { valid: false, reason: 'Envelope encryptedMetadata inválido.' };
  }
  return { valid: true };
}
