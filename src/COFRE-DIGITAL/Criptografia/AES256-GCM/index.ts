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

export async function encryptAes256Gcm(
  plaintext: Uint8Array,
  rawKey: Uint8Array,
  aadText?: string
): Promise<AesGcmEnvelope> {
  const iv = randomBytes(12); // Nonce de 96 bits padrão NIST SP 800-38D
  const key = await importAes256Key(rawKey, ['encrypt']);
  const additionalData = aadText ? new TextEncoder().encode(aadText) : undefined;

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
}

export async function decryptAes256Gcm(
  envelope: AesGcmEnvelope,
  rawKey: Uint8Array
): Promise<Uint8Array> {
  const iv = base64ToBytes(envelope.ivB64);
  const ciphertext = base64ToBytes(envelope.ciphertextB64);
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
