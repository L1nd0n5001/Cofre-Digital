import {
  decryptAes256Gcm,
  encryptAes256Gcm,
  generateAes256Key,
  type AesGcmEnvelope,
} from '../AES256-GCM';
import { decapsulateMlKem1024, encapsulateMlKem1024 } from '../ML-KEM-1024';
import { signMlDsa87, verifyMlDsa87 } from '../ML-DSA-87';
import { randomBytes, sha256Hex, zeroize } from '../utils';
import type { Argon2idParams } from '../Argon2id';
import type { ReactiveOnionLayer } from '../../Aplicacao/Gerenciador/types';

export interface ComponentPqcEnvelope {
  componentName: string;
  version: number;
  sealedAt: string;
  layersCount: number;
  outerEnvelope: AesGcmEnvelope;
  onionLayers: ReactiveOnionLayer[];
  payloadSha256: string;
  signatureB64: string;
}

export interface FolderPqcContainer {
  v: 2;
  format: 'COFRE-FOLDER-PQ-v2';
  outerEnvelope: AesGcmEnvelope;
  layers: ReactiveOnionLayer[];
}

export function isFolderPqcContainer(value: unknown): value is FolderPqcContainer {
  return (
    Boolean(value) &&
    typeof value === 'object' &&
    (value as FolderPqcContainer).format === 'COFRE-FOLDER-PQ-v2' &&
    Array.isArray((value as FolderPqcContainer).layers)
  );
}

/**
 * Sela um registro ou arquivo inteiro em um contêiner opaco ML-KEM-1024 + AES-256-GCM
 * para gravação na pasta criptografada do disco sem expor metadados nem estrutura JSON em aberto.
 */
export async function sealFolderContainerPqc<T>(
  data: T,
  kemPublicKey: Uint8Array,
  aadTag = 'COFRE-FOLDER-ITEM-v2'
): Promise<FolderPqcContainer> {
  const key = generateAes256Key();
  const serialized = new TextEncoder().encode(JSON.stringify(data));
  const outerEnvelope = await encryptAes256Gcm(serialized, key, aadTag);

  const { cipherTextB64, sharedSecret } = encapsulateMlKem1024(kemPublicKey);
  const wrappedLayerKey = await encryptAes256Gcm(
    key,
    sharedSecret,
    `COFRE-FOLDER-KEY:${aadTag}`
  );

  zeroize(key);
  zeroize(sharedSecret);

  return {
    v: 2,
    format: 'COFRE-FOLDER-PQ-v2',
    outerEnvelope,
    layers: [
      {
        layerIndex: 1,
        algorithm: 'ML-KEM-1024+AES-256-GCM',
        encapsulatedKeyB64: cipherTextB64,
        wrappedLayerKey,
        ivB64: outerEnvelope.ivB64,
        aadText: aadTag,
        addedAt: new Date().toISOString(),
        triggerReason: 'Cifragem integral de pasta e registro em disco',
      },
    ],
  };
}

/**
 * Descasca (LIFO) quaisquer camadas Hidra extras e a camada base do contêiner de pasta ML-KEM-1024 + AES-256-GCM.
 */
export async function openFolderContainerPqc<T>(
  input: FolderPqcContainer | T,
  kemSecretKey: Uint8Array
): Promise<{ data: T; peeledLayers: number }> {
  if (!isFolderPqcContainer(input)) {
    return { data: input as T, peeledLayers: 0 };
  }
  if (input.layers.length === 0) {
    throw new Error('Contêiner criptografado sem camadas ML-KEM-1024.');
  }

  const baseLayer = input.layers[0];
  const extraLayers = input.layers.slice(1);
  const baseEnvelope = await peelReactiveOnionLayers(
    input.outerEnvelope,
    extraLayers,
    kemSecretKey
  );

  const shared = decapsulateMlKem1024(baseLayer.encapsulatedKeyB64, kemSecretKey);
  const key = await decryptAes256Gcm(baseLayer.wrappedLayerKey, shared);
  zeroize(shared);

  const plainBytes = await decryptAes256Gcm(baseEnvelope, key);
  zeroize(key);

  const data = JSON.parse(new TextDecoder().decode(plainBytes)) as T;
  return { data, peeledLayers: input.layers.length };
}

/**
 * Aplica 1 camada pós-quântica (ML-KEM-1024 + AES-256-GCM) sobre um envelope existente.
 */
export async function wrapEnvelopeWithPqcLayer(
  innerEnvelope: AesGcmEnvelope,
  kemPublicKey: Uint8Array,
  layerIndex: number,
  triggerReason: string
): Promise<{
  outerEnvelope: AesGcmEnvelope;
  layer: ReactiveOnionLayer;
}> {
  const layerKey = generateAes256Key();
  const serialized = new TextEncoder().encode(JSON.stringify(innerEnvelope));
  const aadText = `COFRE-PQC-LAYER:${layerIndex}`;

  const outerEnvelope = await encryptAes256Gcm(serialized, layerKey, aadText);
  const { cipherTextB64, sharedSecret } = encapsulateMlKem1024(kemPublicKey);
  const wrappedLayerKey = await encryptAes256Gcm(
    layerKey,
    sharedSecret,
    `COFRE-LAYER-KEY:${layerIndex}`
  );

  zeroize(layerKey);
  zeroize(sharedSecret);

  return {
    outerEnvelope,
    layer: {
      layerIndex,
      algorithm: 'ML-KEM-1024+AES-256-GCM',
      encapsulatedKeyB64: cipherTextB64,
      wrappedLayerKey,
      ivB64: outerEnvelope.ivB64,
      aadText,
      addedAt: new Date().toISOString(),
      triggerReason,
    },
  };
}

/**
 * Remove (descasca) todas as camadas reativas ML-KEM-1024 + AES-256-GCM em ordem reversa (LIFO).
 */
export async function peelReactiveOnionLayers(
  outerEnvelope: AesGcmEnvelope,
  layers: ReactiveOnionLayer[] | undefined,
  kemSecretKey: Uint8Array
): Promise<AesGcmEnvelope> {
  if (!layers || layers.length === 0) {
    return outerEnvelope;
  }

  let current: AesGcmEnvelope = outerEnvelope;
  for (let i = layers.length - 1; i >= 0; i--) {
    const layer = layers[i];
    const sharedSecret = decapsulateMlKem1024(layer.encapsulatedKeyB64, kemSecretKey);
    const layerKey = await decryptAes256Gcm(layer.wrappedLayerKey, sharedSecret);
    zeroize(sharedSecret);

    const innerBytes = await decryptAes256Gcm(current, layerKey);
    zeroize(layerKey);

    current = JSON.parse(new TextDecoder().decode(innerBytes)) as AesGcmEnvelope;
  }
  return current;
}

/**
 * Criptografa qualquer componente do programa ponta a ponta com AES-256-GCM, ML-KEM-1024 e ML-DSA-87.
 */
export async function sealComponentPqc<T>(
  componentName: string,
  data: T,
  kemPublicKey: Uint8Array,
  dsaSecretKey: Uint8Array,
  extraLayers = 1
): Promise<ComponentPqcEnvelope> {
  const bytes = new TextEncoder().encode(JSON.stringify(data));
  const payloadSha256 = await sha256Hex(bytes);

  const baseKey = generateAes256Key();
  let currentEnvelope = await encryptAes256Gcm(
    bytes,
    baseKey,
    `COFRE-COMPONENT:${componentName}:v1`
  );
  const baseKem = encapsulateMlKem1024(kemPublicKey);
  const baseWrapped = await encryptAes256Gcm(
    baseKey,
    baseKem.sharedSecret,
    `COFRE-COMPONENT-KEY:${componentName}`
  );
  zeroize(baseKey);
  zeroize(baseKem.sharedSecret);

  const onionLayers: ReactiveOnionLayer[] = [
    {
      layerIndex: 1,
      algorithm: 'ML-KEM-1024+AES-256-GCM',
      encapsulatedKeyB64: baseKem.cipherTextB64,
      wrappedLayerKey: baseWrapped,
      ivB64: currentEnvelope.ivB64,
      aadText: `COFRE-COMPONENT:${componentName}:v1`,
      addedAt: new Date().toISOString(),
      triggerReason: 'Proteção ponta-a-ponta de componente',
    },
  ];

  // Camada(s) adicional(is) quando solicitado
  for (let idx = 2; idx <= extraLayers; idx++) {
    const wrapped = await wrapEnvelopeWithPqcLayer(
      currentEnvelope,
      kemPublicKey,
      idx,
      `Blindagem multi-camada #${idx}`
    );
    currentEnvelope = wrapped.outerEnvelope;
    onionLayers.push(wrapped.layer);
  }

  const sigMsg = `${componentName}|${payloadSha256}|${onionLayers.length}|${currentEnvelope.ivB64}`;
  const signatureB64 = signMlDsa87(sigMsg, dsaSecretKey);

  return {
    componentName,
    version: 1,
    sealedAt: new Date().toISOString(),
    layersCount: onionLayers.length,
    outerEnvelope: currentEnvelope,
    onionLayers,
    payloadSha256,
    signatureB64,
  };
}

export async function openComponentPqc<T>(
  envelope: ComponentPqcEnvelope,
  kemSecretKey: Uint8Array,
  dsaPublicKey: Uint8Array
): Promise<{ data: T; signatureValid: boolean; integrityValid: boolean }> {
  const sigMsg = `${envelope.componentName}|${envelope.payloadSha256}|${envelope.onionLayers.length}|${envelope.outerEnvelope.ivB64}`;
  const signatureValid = verifyMlDsa87(envelope.signatureB64, sigMsg, dsaPublicKey);

  const extra = envelope.onionLayers.slice(1);
  const baseLayer = envelope.onionLayers[0];
  const innerEnvelope = await peelReactiveOnionLayers(
    envelope.outerEnvelope,
    extra,
    kemSecretKey
  );

  const shared = decapsulateMlKem1024(baseLayer.encapsulatedKeyB64, kemSecretKey);
  const baseKey = await decryptAes256Gcm(baseLayer.wrappedLayerKey, shared);
  zeroize(shared);

  const plainBytes = await decryptAes256Gcm(innerEnvelope, baseKey);
  zeroize(baseKey);

  const actualHash = await sha256Hex(plainBytes);
  const integrityValid = actualHash === envelope.payloadSha256;
  const data = JSON.parse(new TextDecoder().decode(plainBytes)) as T;

  return { data, signatureValid, integrityValid };
}

/**
 * Remove todos os vestígios locais da aplicação armazenados no navegador/dispositivo.
 */
export async function wipeDeviceClientTraces(): Promise<{
  clearedCaches: number;
  clearedDatabases: number;
  clearedStorage: boolean;
}> {
  let clearedCaches = 0;
  let clearedDatabases = 0;

  try {
    localStorage.clear();
    sessionStorage.clear();
  } catch {
    // ignora restrições de sandbox
  }

  if (typeof caches !== 'undefined') {
    try {
      const keys = await caches.keys();
      for (const k of keys) {
        await caches.delete(k);
        clearedCaches += 1;
      }
    } catch {
      // ignora
    }
  }

  if (typeof indexedDB !== 'undefined' && typeof indexedDB.databases === 'function') {
    try {
      const dbs = await indexedDB.databases();
      for (const db of dbs) {
        if (db.name) {
          indexedDB.deleteDatabase(db.name);
          clearedDatabases += 1;
        }
      }
    } catch {
      // ignora
    }
  }

  if (typeof navigator !== 'undefined' && 'serviceWorker' in navigator) {
    try {
      const regs = await navigator.serviceWorker.getRegistrations();
      for (const reg of regs) {
        await reg.unregister();
      }
    } catch {
      // ignora
    }
  }

  return {
    clearedCaches,
    clearedDatabases,
    clearedStorage: true,
  };
}

/**
 * Preenchimento em blocos fixos de 4 KiB com bytes aleatórios criptográficos
 * contra análise de tráfego e inferência de tamanho real do arquivo.
 * Formato: [4 bytes uint32BE tamanhoOriginal | plaintext | preenchimento CSPRNG]
 */
export function padPlaintextBlock4K(plaintext: Uint8Array, blockSize = 4096): Uint8Array {
  const headerAndDataLen = 4 + plaintext.byteLength;
  const totalLen = Math.max(blockSize, Math.ceil(headerAndDataLen / blockSize) * blockSize);
  const out = new Uint8Array(totalLen);
  const view = new DataView(out.buffer);
  view.setUint32(0, plaintext.byteLength, false);
  out.set(plaintext, 4);
  const padLen = totalLen - headerAndDataLen;
  if (padLen > 0) {
    out.set(randomBytes(padLen), headerAndDataLen);
  }
  return out;
}

export function unpadPlaintextBlock4K(padded: Uint8Array): Uint8Array {
  if (padded.byteLength < 4) {
    throw new Error('Bloco preenchido inválido (tamanho insuficiente).');
  }
  const view = new DataView(padded.buffer, padded.byteOffset, padded.byteLength);
  const originalLen = view.getUint32(0, false);
  if (4 + originalLen > padded.byteLength) {
    throw new Error('Cabeçalho de preenchimento 4K corrompido.');
  }
  return padded.slice(4, 4 + originalLen);
}

export function countLeadingZeroBits(bytes: Uint8Array): number {
  let zeros = 0;
  for (const byte of bytes) {
    if (byte === 0) {
      zeros += 8;
    } else {
      zeros += Math.clz32(byte) - 24;
      break;
    }
  }
  return zeros;
}

/**
 * Resolve desafio computacional Proof-of-Work SHA-256 para mitigar força bruta automatizada.
 */
export async function solveProofOfWork(
  nonceB64: string,
  difficultyBits: number
): Promise<string> {
  if (difficultyBits <= 0) return '0';
  const clampedBits = Math.min(24, Math.max(0, Math.floor(difficultyBits)));
  const encoder = new TextEncoder();

  for (let counter = 0; counter < 5_000_000; counter++) {
    const candidate = counter.toString(36);
    const bytes = encoder.encode(`${nonceB64}:${candidate}`);
    const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));
    if (countLeadingZeroBits(digest) >= clampedBits) {
      return candidate;
    }
  }
  throw new Error('Tempo limite excedido ao resolver desafio Proof-of-Work.');
}

/**
 * Valida limites mínimos e máximos seguros para parâmetros Argon2id contra ataques de downgrade ou DoS.
 */
export function validateKdfParamsBounds(params: Argon2idParams): boolean {
  return (
    Number.isInteger(params.memorySizeKiB) &&
    params.memorySizeKiB >= 16384 &&
    params.memorySizeKiB <= 262144 &&
    Number.isInteger(params.iterations) &&
    params.iterations >= 2 &&
    params.iterations <= 20 &&
    Number.isInteger(params.parallelism) &&
    params.parallelism >= 1 &&
    params.parallelism <= 4 &&
    params.hashLength === 32
  );
}

