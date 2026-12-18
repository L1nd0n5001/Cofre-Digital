import { base64ToBytes, bytesToBase64, randomBytes, toArrayBuffer } from '../utils';

export interface AesGcmEnvelope {
  algorithm: 'AES-256-GCM';
  ivB64: string;
  ciphertextB64: string;
  aadText?: string;
}

async function importAes256Key(rawKey: Uint8Array, usages: KeyUsage[]): Promise<CryptoKey> {
  if (rawKey.byteLength !== 32) {
    throw new Error(`Chave AES-256-GCM inválida: esperado 32 bytes, recebido ${rawKey.byteLength}.`);
  }
  return crypto.subtle.importKey(
    'raw',
    toArrayBuffer(rawKey),
    { name: 'AES-GCM', length: 256 },
    false,
    usages
  );
}

export function generateAes256Key(): Uint8Array {
  return randomBytes(32);
}

export const AES_GCM_IV_BYTES = 12; // Nonce de 96 bits padrão NIST SP 800-38D
export const AES_GCM_TAG_BYTES = 16; // Tag de autenticação de 128 bits
const MAX_AAD_BYTES = 512;

export async function encryptAes256Gcm(
  plaintext: Uint8Array,
  rawKey: Uint8Array,
  aadText?: string
): Promise<AesGcmEnvelope> {
  if (aadText !== undefined && aadText.length > MAX_AAD_BYTES) {
    throw new Error(`AAD excede limite seguro (${MAX_AAD_BYTES} caracteres).`);
  }
  const iv = randomBytes(AES_GCM_IV_BYTES);
  const key = await importAes256Key(rawKey, ['encrypt']);
  const additionalData = aadText ? new TextEncoder().encode(aadText) : undefined;

  try {
    const encryptedBuffer = await crypto.subtle.encrypt(
      {
        name: 'AES-GCM',
        iv: toArrayBuffer(iv),
        tagLength: 128,
        ...(additionalData ? { additionalData: toArrayBuffer(additionalData) } : {}),
      },
      key,
      toArrayBuffer(plaintext)
    );

    return {
      algorithm: 'AES-256-GCM',
      ivB64: bytesToBase64(iv),
      ciphertextB64: bytesToBase64(new Uint8Array(encryptedBuffer)),
      ...(aadText ? { aadText } : {}),
    };
  } finally {
    iv.fill(0);
    additionalData?.fill(0);
  }
}

export async function decryptAes256Gcm(
  envelope: AesGcmEnvelope,
  rawKey: Uint8Array
): Promise<Uint8Array> {
  if (!envelope || envelope.algorithm !== 'AES-256-GCM') {
    throw new Error('Envelope AES-256-GCM inválido: algoritmo não suportado.');
  }
  if (envelope.aadText !== undefined && envelope.aadText.length > MAX_AAD_BYTES) {
    throw new Error('Envelope AES-256-GCM inválido: AAD excede o limite seguro.');
  }
  const iv = base64ToBytes(envelope.ivB64);
  if (iv.byteLength !== AES_GCM_IV_BYTES) {
    iv.fill(0);
    throw new Error(`Nonce/IV AES-256-GCM inválido: esperado ${AES_GCM_IV_BYTES} bytes, recebido ${iv.byteLength}.`);
  }
  const ciphertext = base64ToBytes(envelope.ciphertextB64);
  if (ciphertext.byteLength < AES_GCM_TAG_BYTES) {
    iv.fill(0);
    ciphertext.fill(0);
    throw new Error('Ciphertext AES-256-GCM inválido: tag de autenticação de 128 bits ausente ou truncada.');
  }
  const key = await importAes256Key(rawKey, ['decrypt']);
  const additionalData = envelope.aadText ? new TextEncoder().encode(envelope.aadText) : undefined;

  try {
    const decryptedBuffer = await crypto.subtle.decrypt(
      {
        name: 'AES-GCM',
        iv: toArrayBuffer(iv),
        tagLength: 128,
        ...(additionalData ? { additionalData: toArrayBuffer(additionalData) } : {}),
      },
      key,
      toArrayBuffer(ciphertext)
    );
    return new Uint8Array(decryptedBuffer);
  } catch {
    throw new Error('Falha na decifragem AES-256-GCM: chave incorreta ou tag de autenticação violada.');
  } finally {
    iv.fill(0);
    ciphertext.fill(0);
    additionalData?.fill(0);
  }
}

export async function encryptAes256GcmWithExplicitIv(
  plaintext: Uint8Array,
  rawKey: Uint8Array,
  iv: Uint8Array,
  aadText?: string
): Promise<Uint8Array> {
  if (iv.byteLength !== AES_GCM_IV_BYTES) {
    throw new Error(`Nonce/IV explícito inválido: esperado ${AES_GCM_IV_BYTES} bytes.`);
  }
  const key = await importAes256Key(rawKey, ['encrypt']);
  const additionalData = aadText ? new TextEncoder().encode(aadText) : undefined;
  try {
    const buf = await crypto.subtle.encrypt(
      {
        name: 'AES-GCM',
        iv: toArrayBuffer(iv),
        tagLength: 128,
        ...(additionalData ? { additionalData: toArrayBuffer(additionalData) } : {}),
      },
      key,
      toArrayBuffer(plaintext)
    );
    return new Uint8Array(buf);
  } finally {
    additionalData?.fill(0);
  }
}

export async function decryptAes256GcmWithExplicitIv(
  ciphertextWithTag: Uint8Array,
  rawKey: Uint8Array,
  iv: Uint8Array,
  aadText?: string
): Promise<Uint8Array> {
  if (iv.byteLength !== AES_GCM_IV_BYTES) {
    throw new Error(`Nonce/IV explícito inválido: esperado ${AES_GCM_IV_BYTES} bytes.`);
  }
  if (ciphertextWithTag.byteLength < AES_GCM_TAG_BYTES) {
    throw new Error('Bloco cifrado inválido: tag GCM truncada.');
  }
  const key = await importAes256Key(rawKey, ['decrypt']);
  const additionalData = aadText ? new TextEncoder().encode(aadText) : undefined;
  try {
    const buf = await crypto.subtle.decrypt(
      {
        name: 'AES-GCM',
        iv: toArrayBuffer(iv),
        tagLength: 128,
        ...(additionalData ? { additionalData: toArrayBuffer(additionalData) } : {}),
      },
      key,
      toArrayBuffer(ciphertextWithTag)
    );
    return new Uint8Array(buf);
  } catch {
    throw new Error('Falha na autenticação AES-256-GCM do bloco: dados corrompidos ou adulterados.');
  } finally {
    additionalData?.fill(0);
  }
}

export async function encryptJsonAes256Gcm<T>(
  data: T,
  rawKey: Uint8Array,
  aadText?: string
): Promise<AesGcmEnvelope> {
  const bytes = new TextEncoder().encode(JSON.stringify(data));
  return encryptAes256Gcm(bytes, rawKey, aadText);
}

export async function decryptJsonAes256Gcm<T>(
  envelope: AesGcmEnvelope,
  rawKey: Uint8Array
): Promise<T> {
  const bytes = await decryptAes256Gcm(envelope, rawKey);
  return JSON.parse(new TextDecoder().decode(bytes)) as T;
}
