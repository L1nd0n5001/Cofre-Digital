import { bytesToHex, hexToBytes, randomBytes, sha256Hex } from '../../Criptografia/utils';

/**
 * Aritmética em Corpo Finito GF(2^8) com polinômio redutor AES x^8 + x^4 + x^3 + x + 1 (0x11b)
 * para Compartilhamento de Segredo de Shamir (K-de-N) sem perda de entropia.
 */

function gfMul(a: number, b: number): number {
  let p = 0;
  let aa = a & 0xff;
  let bb = b & 0xff;
  for (let i = 0; i < 8; i++) {
    if ((bb & 1) !== 0) {
      p ^= aa;
    }
    const carry = aa & 0x80;
    aa = (aa << 1) & 0xff;
    if (carry !== 0) {
      aa ^= 0x1b;
    }
    bb >>= 1;
  }
  return p;
}

function gfPow(base: number, exp: number): number {
  let result = 1;
  let b = base & 0xff;
  let e = exp;
  while (e > 0) {
    if ((e & 1) !== 0) {
      result = gfMul(result, b);
    }
    b = gfMul(b, b);
    e >>= 1;
  }
  return result;
}

function gfInv(a: number): number {
  if (a === 0) {
    throw new Error('Divisão por zero em GF(256).');
  }
  return gfPow(a, 254);
}

export interface RecoveryShare {
  index: number;
  threshold: number;
  totalShares: number;
  vaultId: string;
  token: string;
  fingerprint: string;
}

export interface ParsedRecoveryShare {
  vaultId: string;
  threshold: number;
  index: number;
  data: Uint8Array;
}

/**
 * Divide uma chave secreta (32 bytes) em N fragmentos onde quaisquer K são suficientes.
 */
export async function splitSecretShamir(
  secret: Uint8Array,
  vaultId: string,
  threshold: number,
  totalShares: number
): Promise<RecoveryShare[]> {
  if (threshold < 2 || threshold > totalShares || totalShares > 255) {
    throw new Error('Parâmetros inválidos: exige-se 2 <= limiar <= total <= 255.');
  }

  const sharesData: Uint8Array[] = Array.from(
    { length: totalShares },
    () => new Uint8Array(secret.length)
  );

  for (let byteIdx = 0; byteIdx < secret.length; byteIdx++) {
    // Coeficientes do polinômio f(x) = a_0 + a_1*x + ... + a_{k-1}*x^{k-1}
    const coeffs = new Uint8Array(threshold);
    coeffs[0] = secret[byteIdx];
    const randCoeffs = randomBytes(threshold - 1);
    coeffs.set(randCoeffs, 1);

    for (let shareIdx = 0; shareIdx < totalShares; shareIdx++) {
      const x = shareIdx + 1; // x em 1..N (nunca 0)
      let y = 0;
      for (let power = threshold - 1; power >= 0; power--) {
        y = gfMul(y, x) ^ coeffs[power];
      }
      sharesData[shareIdx][byteIdx] = y;
    }
  }

  const shares: RecoveryShare[] = [];
  for (let i = 0; i < totalShares; i++) {
    const index = i + 1;
    const hexData = bytesToHex(sharesData[i]);
    const checksum = (await sha256Hex(`${vaultId}:${threshold}:${index}:${hexData}`)).slice(0, 8);
    const token = `COFRE-REC-v1:${vaultId}:${threshold}:${index}:${hexData}:${checksum}`;
    shares.push({
      index,
      threshold,
      totalShares,
      vaultId,
      token,
      fingerprint: checksum.toUpperCase(),
    });
  }

  return shares;
}

export async function parseRecoveryShare(rawToken: string): Promise<ParsedRecoveryShare> {
  const clean = rawToken.trim();
  const parts = clean.split(':');
  if (parts.length !== 6 || parts[0] !== 'COFRE-REC-v1') {
    throw new Error('Formato de fragmento de recuperação inválido.');
  }
  const [, vaultId, thresholdStr, indexStr, hexData, checksum] = parts;
  const threshold = Number(thresholdStr);
  const index = Number(indexStr);

  if (!Number.isInteger(threshold) || threshold < 2 || !Number.isInteger(index) || index < 1 || index > 255) {
    throw new Error('Cabeçalho de fragmento inválido.');
  }

  const expectedChecksum = (await sha256Hex(`${vaultId}:${threshold}:${index}:${hexData}`)).slice(0, 8);
  if (expectedChecksum !== checksum) {
    throw new Error(`Checksum inválido no fragmento #${index}.`);
  }

  return {
    vaultId,
    threshold,
    index,
    data: hexToBytes(hexData),
  };
}

/**
 * Reconstrói a chave secreta original por interpolação de Lagrange em GF(256) no ponto x = 0.
 */
export async function reconstructSecretShamir(rawTokens: string[]): Promise<{
  vaultId: string;
  secret: Uint8Array;
}> {
  if (rawTokens.length < 2) {
    throw new Error('Forneça pelo menos 2 fragmentos válidos para reconstrução.');
  }

  const parsed: ParsedRecoveryShare[] = [];
  const seenIndices = new Set<number>();

  for (const token of rawTokens) {
    const p = await parseRecoveryShare(token);
    if (seenIndices.has(p.index)) {
      throw new Error(`Fragmento duplicado detectado (índice #${p.index}).`);
    }
    seenIndices.add(p.index);
    parsed.push(p);
  }

  const vaultId = parsed[0].vaultId;
  const threshold = parsed[0].threshold;
  const secretLen = parsed[0].data.length;

  for (const p of parsed) {
    if (p.vaultId !== vaultId) {
      throw new Error('Os fragmentos pertencem a cofres diferentes.');
    }
    if (p.threshold !== threshold || p.data.length !== secretLen) {
      throw new Error('Os fragmentos possuem parâmetros incompatíveis.');
    }
  }

  if (parsed.length < threshold) {
    throw new Error(`Limiar insuficiente: necessários ${threshold} fragmentos, fornecidos ${parsed.length}.`);
  }

  const active = parsed.slice(0, threshold);
  const secret = new Uint8Array(secretLen);

  for (let byteIdx = 0; byteIdx < secretLen; byteIdx++) {
    let acc = 0;
    for (let i = 0; i < active.length; i++) {
      const xi = active[i].index;
      const yi = active[i].data[byteIdx];
      let lagrange = 1;
      for (let j = 0; j < active.length; j++) {
        if (i === j) continue;
        const xj = active[j].index;
        // L_i(0) = prod (0 - x_j) / (x_i - x_j) em GF(256)
        const num = xj;
        const den = xi ^ xj;
        lagrange = gfMul(lagrange, gfMul(num, gfInv(den)));
      }
      acc ^= gfMul(yi, lagrange);
    }
    secret[byteIdx] = acc;
  }

  return { vaultId, secret };
}
