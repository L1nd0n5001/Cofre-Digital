import { argon2id } from 'hash-wasm';
import { bytesToHex, hkdfExpand, randomBytes, sha256Hex } from '../utils';

export interface Argon2idParams {
  memorySizeKiB: number; // ex: 65536 (64 MiB)
  iterations: number;    // ex: 3
  parallelism: number;   // ex: 1
  hashLength: number;    // 32 bytes (256 bits)
}

export const DEFAULT_ARGON2ID_PARAMS: Argon2idParams = {
  memorySizeKiB: 32768, // 32 MiB — rápido e seguro no navegador multiplataforma
  iterations: 3,
  parallelism: 1,
  hashLength: 32,
};

export interface DerivedMasterMaterial {
  kekBytes: Uint8Array;      // Chave de Envoltório de Chaves (256 bits)
  authProofBytes: Uint8Array; // Segredo de autenticação zero-knowledge (nunca armazenado em claro)
  authVerifierHash: string;  // SHA-256 do segredo de autenticação enviado ao servidor
  durationMs: number;
}

export function generateArgon2Salt(bytes = 16): Uint8Array {
  return randomBytes(bytes);
}

export async function deriveArgon2idRaw(
  password: string,
  salt: Uint8Array,
  params: Argon2idParams = DEFAULT_ARGON2ID_PARAMS
): Promise<{ masterBytes: Uint8Array; durationMs: number }> {
  if (!password) {
    throw new Error('A senha mestra não pode estar vazia.');
  }
  const t0 = performance.now();
  const masterBytes = await argon2id({
    password,
    salt,
    iterations: params.iterations,
    parallelism: params.parallelism,
    memorySize: params.memorySizeKiB,
    hashLength: params.hashLength,
    outputType: 'binary',
  });
  const durationMs = Math.round(performance.now() - t0);
  return { masterBytes, durationMs };
}

/**
 * Deriva chaves independentes via HKDF-SHA256 a partir do resultado do Argon2id:
 * - kekBytes: usada exclusivamente para cifrar/decifrar chaves privadas locais
 * - authProofBytes: usada exclusivamente para provar posse da senha ao servidor (Zero-Knowledge)
 */
export async function deriveVaultMasterMaterial(
  password: string,
  salt: Uint8Array,
  params: Argon2idParams = DEFAULT_ARGON2ID_PARAMS
): Promise<DerivedMasterMaterial> {
  const { masterBytes, durationMs } = await deriveArgon2idRaw(password, salt, params);

  const kekBytes = await hkdfExpand(masterBytes, 'COFRE-DIGITAL:KEK:v1', salt, 32);
  const authProofBytes = await hkdfExpand(masterBytes, 'COFRE-DIGITAL:AUTH:v1', salt, 32);
  const authVerifierHash = await sha256Hex(authProofBytes);

  // Limpa o segredo intermediário da memória
  masterBytes.fill(0);

  return {
    kekBytes,
    authProofBytes,
    authVerifierHash,
    durationMs,
  };
}

export async function computeAuthChallengeResponse(
  authProofBytes: Uint8Array,
  nonceB64: string
): Promise<string> {
  const combined = new TextEncoder().encode(`${bytesToHex(authProofBytes)}:${nonceB64}`);
  return sha256Hex(combined);
}
