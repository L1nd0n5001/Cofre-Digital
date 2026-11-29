import React, { useState } from 'react';
import { Play, ShieldAlert, ShieldCheck } from 'lucide-react';
import {
  decryptAes256Gcm,
  encryptAes256Gcm,
  generateAes256Key,
} from '../../Criptografia/AES256-GCM';
import {
  decapsulateMlKem1024,
  encapsulateMlKem1024,
  ML_KEM_1024_SPECS,
} from '../../Criptografia/ML-KEM-1024';
import {
  ML_DSA_87_SPECS,
  signMlDsa87,
  verifyMlDsa87,
} from '../../Criptografia/ML-DSA-87';
import {
  deriveArgon2idRaw,
  generateArgon2Salt,
} from '../../Criptografia/Argon2id';
import { bytesToHex } from '../../Criptografia/utils';
import type { UnlockedVaultSession } from '../Gerenciador/types';

interface CryptoLabViewProps {
  session: UnlockedVaultSession;
}

export const CryptoLabView: React.FC<CryptoLabViewProps> = ({ session }) => {
  // AES-256-GCM
  const [aesPlaintext, setAesPlaintext] = useState('Dados confidenciais protegidos por AES-256-GCM.');
  const [aesAad, setAesAad] = useState('COFRE-DIGITAL-AAD-v1');
  const [aesResult, setAesResult] = useState<{
    ivB64: string;
    ciphertextB64: string;
    decrypted: string;
    durationMs: number;
  } | null>(null);

  // ML-KEM-1024
  const [kemResult, setKemResult] = useState<{
    cipherTextPreview: string;
    cipherTextLength: number;
    encapSecretHex: string;
    decapSecretHex: string;
    matched: boolean;
    durationMs: number;
  } | null>(null);

  // ML-DSA-87
  const [dsaMessage, setDsaMessage] = useState('Documento autorizado para assinatura pós-quântica ML-DSA-87.');
  const [dsaSignature, setDsaSignature] = useState('');
  const [dsaVerified, setDsaVerified] = useState<boolean | null>(null);
  const [dsaDurationMs, setDsaDurationMs] = useState<number | null>(null);

  // Argon2id
  const [argonPass, setArgonPass] = useState('teste-entropia-cofre');
  const [argonMemMiB, setArgonMemMiB] = useState(16);
  const [argonIter, setArgonIter] = useState(2);
  const [argonResult, setArgonResult] = useState<{
    saltHex: string;
    hashHex: string;
    durationMs: number;
  } | null>(null);

  async function runAesTest() {
    const t0 = performance.now();
    const key = generateAes256Key();
    const bytes = new TextEncoder().encode(aesPlaintext);
    const envelope = await encryptAes256Gcm(bytes, key, aesAad || undefined);
    const recovered = await decryptAes256Gcm(envelope, key);
    key.fill(0);
    setAesResult({
      ivB64: envelope.ivB64,
      ciphertextB64: envelope.ciphertextB64,
      decrypted: new TextDecoder().decode(recovered),
      durationMs: Math.round((performance.now() - t0) * 10) / 10,
    });
  }

  function runKemTest() {
    const t0 = performance.now();
    const enc = encapsulateMlKem1024(session.kemPublicKey);
    const decap = decapsulateMlKem1024(enc.cipherTextB64, session.kemSecretKey);
    const encHex = bytesToHex(enc.sharedSecret);
    const decHex = bytesToHex(decap);
    enc.sharedSecret.fill(0);
    decap.fill(0);

    setKemResult({
      cipherTextPreview: enc.cipherTextB64.slice(0, 48) + '…',
      cipherTextLength: ML_KEM_1024_SPECS.cipherTextBytes,
      encapSecretHex: encHex,
      decapSecretHex: decHex,
      matched: encHex === decHex,
      durationMs: Math.round((performance.now() - t0) * 10) / 10,
    });
  }

  function runDsaSign() {
    const t0 = performance.now();
    const sig = signMlDsa87(dsaMessage, session.dsaSecretKey);
    setDsaSignature(sig);
    setDsaVerified(verifyMlDsa87(sig, dsaMessage, session.dsaPublicKey));
    setDsaDurationMs(Math.round((performance.now() - t0) * 10) / 10);
  }

  function runDsaVerify() {
    if (!dsaSignature) return;
    setDsaVerified(verifyMlDsa87(dsaSignature, dsaMessage, session.dsaPublicKey));
  }

  async function runArgonTest() {
    const salt = generateArgon2Salt(16);
    const { masterBytes, durationMs } = await deriveArgon2idRaw(argonPass || 'vazio', salt, {
      memorySizeKiB: argonMemMiB * 1024,
      iterations: argonIter,
      parallelism: 1,
      hashLength: 32,
    });
    const hashHex = bytesToHex(masterBytes);
    masterBytes.fill(0);
    setArgonResult({
      saltHex: bytesToHex(salt),
      hashHex,
      durationMs,
    });
  }

  return (
    <div className="space-y-6">
      <div className="space-y-1">
        <h1 className="text-2xl font-semibold text-slate-900 dark:text-slate-100 text-balance">
          Motor Criptográfico Híbrido Pós-Quântico
        </h1>
        <p className="text-sm text-slate-600 dark:text-slate-400">
          Execute e inspecione os quatro módulos reais em Criptografia/ usando as chaves ativas do cofre em memória.
        </p>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* 1. AES256-GCM */}
        <section className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-4">
          <div className="flex items-center justify-between gap-4">
            <div>
              <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                AES256-GCM (Web Crypto)
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Chave 256 bits · Nonce 96 bits · Tag de Autenticação 128 bits
              </p>
            </div>
            <button
              type="button"
              onClick={() => void runAesTest()}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium bg-blue-700 hover:bg-blue-800 text-white rounded-lg whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Play className="w-3.5 h-3.5" />
              <span>Cifrar e Decifrar</span>
            </button>
          </div>

          <div className="space-y-2">
            <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
              Texto em Claro
            </label>
            <input
              type="text"
              value={aesPlaintext}
              onChange={(e) => setAesPlaintext(e.target.value)}
              className="w-full h-10 px-3 text-sm rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
            />
          </div>

          <div className="space-y-2">
            <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
              AAD (Dados Autenticados Adicionais)
            </label>
            <input
              type="text"
              value={aesAad}
              onChange={(e) => setAesAad(e.target.value)}
              className="w-full h-10 px-3 text-xs font-mono rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
            />
          </div>

          {aesResult && (
            <div className="p-3.5 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 space-y-2 text-xs font-mono">
              <div className="text-emerald-700 dark:text-emerald-400">
                Ciclo completo em {aesResult.durationMs} ms · Decifrado: "{aesResult.decrypted}"
              </div>
              <div className="text-slate-600 dark:text-slate-400 break-all">
                IV: {aesResult.ivB64}
              </div>
              <div className="text-slate-600 dark:text-slate-400 break-all">
                Ciphertext+Tag: {aesResult.ciphertextB64}
              </div>
            </div>
          )}
        </section>

        {/* 2. ML-KEM-1024 */}
        <section className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-4">
          <div className="flex items-center justify-between gap-4">
            <div>
              <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                ML-KEM-1024 (NIST FIPS 203)
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                {ML_KEM_1024_SPECS.securityCategory} · PK {ML_KEM_1024_SPECS.publicKeyBytes} B · SK {ML_KEM_1024_SPECS.secretKeyBytes} B
              </p>
            </div>
            <button
              type="button"
              onClick={runKemTest}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium bg-blue-700 hover:bg-blue-800 text-white rounded-lg whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Play className="w-3.5 h-3.5" />
              <span>Encapsular Segredo</span>
            </button>
          </div>

          <p className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
            Usa a chave pública ML-KEM-1024 do cofre para gerar um segredo compartilhado de 256 bits e um texto cifrado de {ML_KEM_1024_SPECS.cipherTextBytes} bytes, desencapsulado em seguida com a chave privada em memória.
          </p>

          {kemResult && (
            <div className="p-3.5 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 space-y-2 text-xs font-mono">
              <div className={kemResult.matched ? 'text-emerald-700 dark:text-emerald-400' : 'text-red-600'}>
                {kemResult.matched ? 'Segredo compartilhado idêntico' : 'Divergência'} · {kemResult.durationMs} ms
              </div>
              <div className="text-slate-600 dark:text-slate-400 break-all">
                Cápsula ({kemResult.cipherTextLength} B): {kemResult.cipherTextPreview}
              </div>
              <div className="text-slate-600 dark:text-slate-400 break-all">
                Segredo Encapsulado: {kemResult.encapSecretHex}
              </div>
              <div className="text-slate-600 dark:text-slate-400 break-all">
                Segredo Desencapsulado: {kemResult.decapSecretHex}
              </div>
            </div>
          )}
        </section>

        {/* 3. ML-DSA-87 */}
        <section className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-4">
          <div className="flex items-center justify-between gap-4">
            <div>
              <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                ML-DSA-87 (NIST FIPS 204)
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                {ML_DSA_87_SPECS.securityCategory} · Assinatura {ML_DSA_87_SPECS.signatureBytes} B
              </p>
            </div>
            <div className="flex items-center gap-2 shrink-0">
              <button
                type="button"
                onClick={runDsaSign}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium bg-blue-700 hover:bg-blue-800 text-white rounded-lg whitespace-nowrap shrink-0 cursor-pointer"
              >
                <Play className="w-3.5 h-3.5" />
                <span>Assinar</span>
              </button>
              <button
                type="button"
                onClick={runDsaVerify}
                disabled={!dsaSignature}
                className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium border border-slate-300 dark:border-slate-700 rounded-lg hover:bg-slate-50 dark:hover:bg-slate-800 disabled:opacity-40 text-slate-700 dark:text-slate-200 whitespace-nowrap shrink-0 cursor-pointer"
              >
                <span>Verificar</span>
              </button>
            </div>
          </div>

          <div className="space-y-2">
            <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
              Mensagem (altere após assinar e clique em Verificar para testar detecção de adulteração)
            </label>
            <textarea
              rows={2}
              value={dsaMessage}
              onChange={(e) => setDsaMessage(e.target.value)}
              className="w-full p-2.5 text-sm rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
            />
          </div>

          {dsaSignature && (
            <div className="p-3.5 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 space-y-2 text-xs">
              <div className="flex items-center gap-2 font-medium">
                {dsaVerified ? (
                  <span className="inline-flex items-center gap-1.5 text-emerald-700 dark:text-emerald-400">
                    <ShieldCheck className="w-4 h-4" />
                    Assinatura ML-DSA-87 Válida ({dsaDurationMs} ms)
                  </span>
                ) : (
                  <span className="inline-flex items-center gap-1.5 text-red-700 dark:text-red-400">
                    <ShieldAlert className="w-4 h-4" />
                    Assinatura Inválida — Mensagem Alterada
                  </span>
                )}
              </div>
              <code className="block font-mono text-slate-600 dark:text-slate-400 break-all">
                {dsaSignature.slice(0, 140)}… ({ML_DSA_87_SPECS.signatureBytes} bytes)
              </code>
            </div>
          )}
        </section>

        {/* 4. Argon2id */}
        <section className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-4">
          <div className="flex items-center justify-between gap-4">
            <div>
              <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                Argon2id (KDF WebAssembly)
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Resistente a força bruta em GPU/ASIC · Derivação de 256 bits
              </p>
            </div>
            <button
              type="button"
              onClick={() => void runArgonTest()}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium bg-blue-700 hover:bg-blue-800 text-white rounded-lg whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Play className="w-3.5 h-3.5" />
              <span>Derivar Chave</span>
            </button>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
            <div className="space-y-1.5">
              <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                Senha de Teste
              </label>
              <input
                type="text"
                value={argonPass}
                onChange={(e) => setArgonPass(e.target.value)}
                className="w-full h-10 px-3 text-sm rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
              />
            </div>
            <div className="space-y-1.5">
              <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                Memória (MiB)
              </label>
              <select
                value={argonMemMiB}
                onChange={(e) => setArgonMemMiB(Number(e.target.value))}
                className="w-full h-10 px-3 text-sm rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
              >
                <option value={16}>16 MiB</option>
                <option value={32}>32 MiB</option>
                <option value={64}>64 MiB</option>
              </select>
            </div>
            <div className="space-y-1.5">
              <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                Iterações
              </label>
              <select
                value={argonIter}
                onChange={(e) => setArgonIter(Number(e.target.value))}
                className="w-full h-10 px-3 text-sm rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
              >
                <option value={2}>2 iterações</option>
                <option value={3}>3 iterações</option>
                <option value={4}>4 iterações</option>
              </select>
            </div>
          </div>

          {argonResult && (
            <div className="p-3.5 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 space-y-2 text-xs font-mono">
              <div className="text-emerald-700 dark:text-emerald-400">
                Derivado em {argonResult.durationMs} ms ({argonMemMiB} MiB · {argonIter} iter)
              </div>
              <div className="text-slate-600 dark:text-slate-400 break-all">
                Salt (128 bits): {argonResult.saltHex}
              </div>
              <div className="text-slate-600 dark:text-slate-400 break-all">
                Chave (256 bits): {argonResult.hashHex}
              </div>
            </div>
          )}
        </section>
      </div>
    </div>
  );
};
