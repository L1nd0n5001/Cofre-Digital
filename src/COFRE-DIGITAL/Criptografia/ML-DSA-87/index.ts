import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { base64ToBytes, bytesToBase64, fingerprintKey } from '../utils';

export interface MlDsa87KeyPair {
  algorithm: 'ML-DSA-87';
  standard: 'NIST FIPS 204';
  publicKey: Uint8Array; // 2592 bytes
  secretKey: Uint8Array; // 4896 bytes
}

export const ML_DSA_87_SPECS = {
  algorithm: 'ML-DSA-87',
  standard: 'NIST FIPS 204',
  securityCategory: 'Nível 5 (256 bits pós-quântico)',
  publicKeyBytes: ml_dsa87.lengths.publicKey ?? 2592,
  secretKeyBytes: ml_dsa87.lengths.secretKey ?? 4896,
  signatureBytes: ml_dsa87.lengths.signature ?? 4627,
};

export function generateMlDsa87KeyPair(): MlDsa87KeyPair {
  const { publicKey, secretKey } = ml_dsa87.keygen();
  return {
    algorithm: 'ML-DSA-87',
    standard: 'NIST FIPS 204',
    publicKey,
    secretKey,
  };
}

export function generateMlDsa87KeyPairFromSeed(seed: Uint8Array): MlDsa87KeyPair {
  if (seed.byteLength !== 32) {
    throw new Error(`Semente ML-DSA-87 inválida: esperado 32 bytes, recebido ${seed.byteLength}.`);
  }
  const { publicKey, secretKey } = ml_dsa87.keygen(seed);
  return {
    algorithm: 'ML-DSA-87',
    standard: 'NIST FIPS 204',
    publicKey,
    secretKey,
  };
}

export function signMlDsa87(message: Uint8Array | string, secretKey: Uint8Array): string {
  const msgBytes = typeof message === 'string' ? new TextEncoder().encode(message) : message;
  const sig = ml_dsa87.sign(msgBytes, secretKey);
  return bytesToBase64(sig);
}

export function verifyMlDsa87(
  signatureB64: string,
  message: Uint8Array | string,
  publicKey: Uint8Array
): boolean {
  try {
    const sigBytes = base64ToBytes(signatureB64);
    const msgBytes = typeof message === 'string' ? new TextEncoder().encode(message) : message;
    return ml_dsa87.verify(sigBytes, msgBytes, publicKey);
  } catch {
    return false;
  }
}

export async function getMlDsaFingerprint(publicKey: Uint8Array): Promise<string> {
  return fingerprintKey(publicKey);
}
