import { ml_kem1024 } from '@noble/post-quantum/ml-kem.js';
import { base64ToBytes, bytesToBase64, fingerprintKey } from '../utils';

export interface MlKem1024KeyPair {
  algorithm: 'ML-KEM-1024';
  standard: 'NIST FIPS 203';
  publicKey: Uint8Array; // 1568 bytes
  secretKey: Uint8Array; // 3168 bytes
}

export interface MlKemEncapsulation {
  cipherTextB64: string; // 1568 bytes em Base64
  sharedSecret: Uint8Array; // 32 bytes
}

export const ML_KEM_1024_SPECS = {
  algorithm: 'ML-KEM-1024',
  standard: 'NIST FIPS 203',
  securityCategory: 'Nível 5 (equivalente AES-256 pós-quântico)',
  publicKeyBytes: ml_kem1024.lengths.publicKey ?? 1568,
  secretKeyBytes: ml_kem1024.lengths.secretKey ?? 3168,
  cipherTextBytes: ml_kem1024.lengths.cipherText ?? 1568,
  sharedSecretBytes: 32,
};

export function generateMlKem1024KeyPair(): MlKem1024KeyPair {
  const { publicKey, secretKey } = ml_kem1024.keygen();
  return {
    algorithm: 'ML-KEM-1024',
    standard: 'NIST FIPS 203',
    publicKey,
    secretKey,
  };
}

export function encapsulateMlKem1024(publicKey: Uint8Array): MlKemEncapsulation {
  const { cipherText, sharedSecret } = ml_kem1024.encapsulate(publicKey);
  return {
    cipherTextB64: bytesToBase64(cipherText),
    sharedSecret,
  };
}

export function decapsulateMlKem1024(cipherTextB64: string, secretKey: Uint8Array): Uint8Array {
  const cipherText = base64ToBytes(cipherTextB64);
  return ml_kem1024.decapsulate(cipherText, secretKey);
}

export async function getMlKemFingerprint(publicKey: Uint8Array): Promise<string> {
  return fingerprintKey(publicKey);
}
