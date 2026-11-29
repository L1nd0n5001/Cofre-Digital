import {
  decryptJsonAes256Gcm,
  encryptAes256Gcm,
  decryptAes256Gcm,
  encryptJsonAes256Gcm,
  generateAes256Key,
  type AesGcmEnvelope,
} from '../../Criptografia/AES256-GCM';
import {
  generateMlKem1024KeyPair,
  getMlKemFingerprint,
} from '../../Criptografia/ML-KEM-1024';
import {
  generateMlDsa87KeyPair,
  getMlDsaFingerprint,
} from '../../Criptografia/ML-DSA-87';
import { base64ToBytes, bytesToBase64 } from '../../Criptografia/utils';
import type { PlainKeyring } from '../../Aplicacao/Gerenciador/types';

export interface SealedKeyringBundle {
  vaultWrappingKey: Uint8Array;
  passwordWrappedVaultKey: AesGcmEnvelope;
  encryptedKeyring: AesGcmEnvelope;
  keyring: PlainKeyring;
  kemPublicKey: Uint8Array;
  kemSecretKey: Uint8Array;
  dsaPublicKey: Uint8Array;
  dsaSecretKey: Uint8Array;
  kemFingerprint: string;
  dsaFingerprint: string;
}

/**
 * Cria um novo chaveiro pós-quântico (ML-KEM-1024 + ML-DSA-87) e envolve-o em duas camadas:
 * 1) vaultWrappingKey (256 bits) cifra o PlainKeyring
 * 2) KEK (derivada do Argon2id) cifra a vaultWrappingKey
 */
export async function createSealedKeyring(
  vaultId: string,
  kekBytes: Uint8Array
): Promise<SealedKeyringBundle> {
  const now = new Date().toISOString();
  const kem = generateMlKem1024KeyPair();
  const dsa = generateMlDsa87KeyPair();

  const keyring: PlainKeyring = {
    vaultId,
    keyVersion: 1,
    createdAt: now,
    rotatedAt: now,
    kemPublicKeyB64: bytesToBase64(kem.publicKey),
    kemSecretKeyB64: bytesToBase64(kem.secretKey),
    dsaPublicKeyB64: bytesToBase64(dsa.publicKey),
    dsaSecretKeyB64: bytesToBase64(dsa.secretKey),
  };

  const vaultWrappingKey = generateAes256Key();
  const passwordWrappedVaultKey = await encryptAes256Gcm(
    vaultWrappingKey,
    kekBytes,
    `COFRE-WRAP:${vaultId}:v1`
  );
  const encryptedKeyring = await encryptJsonAes256Gcm(
    keyring,
    vaultWrappingKey,
    `COFRE-KEYRING:${vaultId}:v1`
  );

  const kemFingerprint = await getMlKemFingerprint(kem.publicKey);
  const dsaFingerprint = await getMlDsaFingerprint(dsa.publicKey);

  return {
    vaultWrappingKey,
    passwordWrappedVaultKey,
    encryptedKeyring,
    keyring,
    kemPublicKey: kem.publicKey,
    kemSecretKey: kem.secretKey,
    dsaPublicKey: dsa.publicKey,
    dsaSecretKey: dsa.secretKey,
    kemFingerprint,
    dsaFingerprint,
  };
}

export async function unwrapKeyringWithKek(
  vaultId: string,
  kekBytes: Uint8Array,
  passwordWrappedVaultKey: AesGcmEnvelope,
  encryptedKeyring: AesGcmEnvelope
): Promise<{
  vaultWrappingKey: Uint8Array;
  keyring: PlainKeyring;
  kemPublicKey: Uint8Array;
  kemSecretKey: Uint8Array;
  dsaPublicKey: Uint8Array;
  dsaSecretKey: Uint8Array;
}> {
  const vaultWrappingKey = await decryptAes256Gcm(passwordWrappedVaultKey, kekBytes);
  return unwrapKeyringWithVaultKey(vaultWrappingKey, encryptedKeyring);
}

export async function unwrapKeyringWithVaultKey(
  vaultWrappingKey: Uint8Array,
  encryptedKeyring: AesGcmEnvelope
): Promise<{
  vaultWrappingKey: Uint8Array;
  keyring: PlainKeyring;
  kemPublicKey: Uint8Array;
  kemSecretKey: Uint8Array;
  dsaPublicKey: Uint8Array;
  dsaSecretKey: Uint8Array;
}> {
  const keyring = await decryptJsonAes256Gcm<PlainKeyring>(encryptedKeyring, vaultWrappingKey);
  return {
    vaultWrappingKey,
    keyring,
    kemPublicKey: base64ToBytes(keyring.kemPublicKeyB64),
    kemSecretKey: base64ToBytes(keyring.kemSecretKeyB64),
    dsaPublicKey: base64ToBytes(keyring.dsaPublicKeyB64),
    dsaSecretKey: base64ToBytes(keyring.dsaSecretKeyB64),
  };
}

export async function rotateAsymmetricKeys(
  currentKeyring: PlainKeyring,
  vaultWrappingKey: Uint8Array
): Promise<{
  keyring: PlainKeyring;
  encryptedKeyring: AesGcmEnvelope;
  kemPublicKey: Uint8Array;
  kemSecretKey: Uint8Array;
  dsaPublicKey: Uint8Array;
  dsaSecretKey: Uint8Array;
  kemFingerprint: string;
  dsaFingerprint: string;
}> {
  const now = new Date().toISOString();
  const nextVersion = currentKeyring.keyVersion + 1;
  const kem = generateMlKem1024KeyPair();
  const dsa = generateMlDsa87KeyPair();

  const keyring: PlainKeyring = {
    vaultId: currentKeyring.vaultId,
    keyVersion: nextVersion,
    createdAt: currentKeyring.createdAt,
    rotatedAt: now,
    kemPublicKeyB64: bytesToBase64(kem.publicKey),
    kemSecretKeyB64: bytesToBase64(kem.secretKey),
    dsaPublicKeyB64: bytesToBase64(dsa.publicKey),
    dsaSecretKeyB64: bytesToBase64(dsa.secretKey),
  };

  const encryptedKeyring = await encryptJsonAes256Gcm(
    keyring,
    vaultWrappingKey,
    `COFRE-KEYRING:${currentKeyring.vaultId}:v${nextVersion}`
  );

  const kemFingerprint = await getMlKemFingerprint(kem.publicKey);
  const dsaFingerprint = await getMlDsaFingerprint(dsa.publicKey);

  return {
    keyring,
    encryptedKeyring,
    kemPublicKey: kem.publicKey,
    kemSecretKey: kem.secretKey,
    dsaPublicKey: dsa.publicKey,
    dsaSecretKey: dsa.secretKey,
    kemFingerprint,
    dsaFingerprint,
  };
}
