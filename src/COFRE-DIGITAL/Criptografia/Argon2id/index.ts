import { argon2id } from 'hash-wasm';
import { generateMlDsa87KeyPairFromSeed, signMlDsa87 } from '../ML-DSA-87';
import { bytesToBase64, bytesToHex, hkdfExpand, randomBytes, sha256Hex, toArrayBuffer, zeroize } from '../utils';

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
  kekBytes: Uint8Array;          // Chave de Envoltório de Chaves (256 bits)
  authProofBytes: Uint8Array;    // Segredo legado HKDF (compatibilidade)
  authVerifierHash: string;      // SHA-256 legado (compatibilidade)
  authPublicKeyB64: string;      // Chave pública ML-DSA-87 de login (armazenada no servidor, zero segredo!)
  authSecretKey: Uint8Array;     // Chave privada ML-DSA-87 efêmera em RAM para assinar o desafio único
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
 * Deriva material criptográfico independente via HKDF-SHA256 a partir do Argon2id:
 * - kekBytes: usada exclusivamente para cifrar/decifrar chaves privadas locais
 * - authPublicKeyB64 / authSecretKey: par ML-DSA-87 para prova vinculada a desafio único (anti-replay)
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
  const authSeed = await hkdfExpand(masterBytes, 'COFRE-DIGITAL:AUTH-DSA:v2', salt, 32);

  // Limpa imediatamente o segredo intermediário e a semente da memória
  zeroize(masterBytes);
  const authKeyPair = generateMlDsa87KeyPairFromSeed(authSeed);
  zeroize(authSeed);

  return {
    kekBytes,
    authProofBytes,
    authVerifierHash,
    authPublicKeyB64: bytesToBase64(authKeyPair.publicKey),
    authSecretKey: authKeyPair.secretKey,
    durationMs,
  };
}

export function buildUnlockChallengeMessage(
  vaultId: string,
  challengeId: string,
  nonceB64: string,
  powNonce: string
): string {
  return `COFRE-UNLOCK-v2|${vaultId}|${challengeId}|${nonceB64}|${powNonce}`;
}

export function signUnlockChallenge(
  authSecretKey: Uint8Array,
  vaultId: string,
  challengeId: string,
  nonceB64: string,
  powNonce: string
): string {
  const msg = buildUnlockChallengeMessage(vaultId, challengeId, nonceB64, powNonce);
  return signMlDsa87(msg, authSecretKey);
}

/**
 * Prova HMAC-SHA256 vinculada ao desafio único para cofres legados (v1) sem transmitir o segredo cru.
 */
export async function computeLegacyBoundChallengeProof(
  authProofBytes: Uint8Array,
  vaultId: string,
  challengeId: string,
  nonceB64: string,
  powNonce: string
): Promise<string> {
  const verifierHex = await sha256Hex(authProofBytes);
  const key = await crypto.subtle.importKey(
    'raw',
    toArrayBuffer(new TextEncoder().encode(verifierHex)),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const msg = `COFRE-LEGACY-UNLOCK-v1|${vaultId}|${challengeId}|${nonceB64}|${powNonce}`;
  const sig = await crypto.subtle.sign('HMAC', key, toArrayBuffer(new TextEncoder().encode(msg)));
  return bytesToHex(new Uint8Array(sig));
}

export async function computeAuthChallengeResponse(
  authProofBytes: Uint8Array,
  nonceB64: string
): Promise<string> {
  const combined = new TextEncoder().encode(`${bytesToHex(authProofBytes)}:${nonceB64}`);
  return sha256Hex(combined);
}
