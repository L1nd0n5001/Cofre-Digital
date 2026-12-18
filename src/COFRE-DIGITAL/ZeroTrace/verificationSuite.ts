import { sealFileHybridPqc, openFileHybridPqc } from '../Armazenamento/Arquivos';
import { openBlobChunkedPqc, sealBlobChunkedPqc } from '../Armazenamento/Arquivos/chunked';
import { decryptAes256Gcm, encryptAes256Gcm } from '../Criptografia/AES256-GCM';
import {
  buildUnlockChallengeMessage,
  DEFAULT_ARGON2ID_PARAMS,
  signUnlockChallenge,
} from '../Criptografia/Argon2id';
import { generateMlKem1024KeyPair } from '../Criptografia/ML-KEM-1024';
import {
  generateMlDsa87KeyPair,
  generateMlDsa87KeyPairFromSeed,
  verifyMlDsa87,
} from '../Criptografia/ML-DSA-87';
import { reconstructSecretShamir, splitSecretShamir } from '../Chaves/Recuperacao';
import {
  countLeadingZeroBits,
  openComponentPqc,
  openFolderContainerPqc,
  padPlaintextBlock4K,
  peelReactiveOnionLayers,
  sealComponentPqc,
  sealFolderContainerPqc,
  solveProofOfWork,
  unpadPlaintextBlock4K,
  validateKdfParamsBounds,
  wrapEnvelopeWithPqcLayer,
} from '../Criptografia/QuantumShield';
import { createSignedAuditEntry, GENESIS_AUDIT_HASH, verifyAuditLedger } from '../Auditoria';
import { bytesToHex, randomBytes, zeroize } from '../Criptografia/utils';
import {
  createSafeDisguisedBinarySample,
  createSafeEicarTestSample,
  inspectRuntimeIntegrity,
  scanBufferForMalware,
} from '../Seguranca/MalwareShield';
import {
  isValidAesGcmEnvelopeStrict,
  isValidKdfParamsStrict,
  validateAuditEntrySchema,
  validateChunkManifestSchema,
} from '../Seguranca/SchemaValidator';
import {
  buildResidualExposureAssessment,
  canExecuteDeviceSanitization,
  evaluateSsdOverwritePolicy,
} from './policyEngine';
import {
  finalizeSignedSanitizationReport,
  findIncompleteJournalEntries,
  verifySanitizationReport,
} from './journalManager';
import type {
  DetectedStorageDevice,
  ZeroTraceJournalEntry,
  ZeroTraceTestResult,
} from './types';

/**
 * Suíte independente de verificação criptográfica e conformidade NIST SP 800-88 Rev. 2
 * para o módulo QUANTUM ZERO TRACE.
 */
export async function runIndependentZeroTraceTests(): Promise<ZeroTraceTestResult[]> {
  const results: ZeroTraceTestResult[] = [];
  const kem = generateMlKem1024KeyPair();
  const dsa = generateMlDsa87KeyPair();

  // Teste 1: Chaves independentes por arquivo
  {
    const t0 = performance.now();
    try {
      const f1 = await sealFileHybridPqc({
        fileId: 'tst-f1',
        vaultId: 'tst-v1',
        name: 'segredo-a.txt',
        mimeType: 'text/plain',
        category: 'nota',
        tags: [],
        plaintext: new TextEncoder().encode('CONTEUDO CONFIDENCIAL A'),
        keyVersion: 1,
        kemPublicKey: kem.publicKey,
        dsaSecretKey: dsa.secretKey,
      });

      const f2 = await sealFileHybridPqc({
        fileId: 'tst-f2',
        vaultId: 'tst-v1',
        name: 'segredo-b.txt',
        mimeType: 'text/plain',
        category: 'nota',
        tags: [],
        plaintext: new TextEncoder().encode('CONTEUDO CONFIDENCIAL A'),
        keyVersion: 1,
        kemPublicKey: kem.publicKey,
        dsaSecretKey: dsa.secretKey,
      });

      const distinctIv = f1.payload.ciphertextEnvelope.ivB64 !== f2.payload.ciphertextEnvelope.ivB64;
      const distinctKem = f1.payload.encapsulatedKeyB64 !== f2.payload.encapsulatedKeyB64;
      const distinctDek = f1.payload.wrappedDek.ciphertextB64 !== f2.payload.wrappedDek.ciphertextB64;
      const distinctCipher =
        f1.payload.ciphertextEnvelope.ciphertextB64 !== f2.payload.ciphertextEnvelope.ciphertextB64;

      results.push({
        id: 'ZT-01',
        name: 'Chaves independentes por arquivo (AES-256-GCM + ML-KEM-1024)',
        passed: distinctIv && distinctKem && distinctDek && distinctCipher,
        durationMs: Math.round((performance.now() - t0) * 10) / 10,
        details:
          distinctIv && distinctKem && distinctDek && distinctCipher
            ? 'Dois arquivos com conteúdo idêntico produziram DEKs, IVs e cápsulas ML-KEM-1024 distintos.'
            : 'Falha: reutilização de material criptográfico detectada.',
      });
    } catch (err) {
      results.push({
        id: 'ZT-01',
        name: 'Chaves independentes por arquivo (AES-256-GCM + ML-KEM-1024)',
        passed: false,
        durationMs: Math.round((performance.now() - t0) * 10) / 10,
        details: (err as Error).message,
      });
    }
  }

  // Teste 2: Irrecuperabilidade após exclusão criptográfica da DEK (simulando blocos remapeados residuais)
  {
    const t0 = performance.now();
    try {
      const sealed = await sealFileHybridPqc({
        fileId: 'tst-erase',
        vaultId: 'tst-v1',
        name: 'bloco-residual.bin',
        mimeType: 'application/octet-stream',
        category: 'documento',
        tags: [],
        plaintext: new TextEncoder().encode('DADO-SENSIVEL-QUE-NAO-PODE-SER-RECUPERADO'),
        keyVersion: 1,
        kemPublicKey: kem.publicKey,
        dsaSecretKey: dsa.secretKey,
      });

      // Mantém ciphertextEnvelope intacto (como um bloco remapeado no SSD), mas destrói wrappedDek e encapsulatedKeyB64
      const purgedPayload = {
        ...sealed.payload,
        encapsulatedKeyB64: '0'.repeat(64),
        wrappedDek: {
          ...sealed.payload.wrappedDek,
          ciphertextB64: 'AAAA',
        },
      };

      let decryptionFailed = false;
      try {
        await openFileHybridPqc(purgedPayload, kem.secretKey, dsa.publicKey);
      } catch {
        decryptionFailed = true;
      }

      results.push({
        id: 'ZT-02',
        name: 'Irrecuperabilidade após Cryptographic Erase (ciphertext residual ilegível)',
        passed: decryptionFailed,
        durationMs: Math.round((performance.now() - t0) * 10) / 10,
        details: decryptionFailed
          ? 'Mesmo com ciphertext AES-256-GCM preservado, a destruição do envoltório DEK impediu a decifragem.'
          : 'Falha crítica: conteúdo recuperado após destruição da chave.',
      });
    } catch (err) {
      results.push({
        id: 'ZT-02',
        name: 'Irrecuperabilidade após Cryptographic Erase (ciphertext residual ilegível)',
        passed: false,
        durationMs: Math.round((performance.now() - t0) * 10) / 10,
        details: (err as Error).message,
      });
    }
  }

  // Teste 3: Rejeição de sobrescrita repetida como garantia em SSD/NVMe
  {
    const t0 = performance.now();
    const nvmePolicy = evaluateSsdOverwritePolicy('SSD/NVMe');
    const sataPolicy = evaluateSsdOverwritePolicy('SSD/SATA');
    const exposure = buildResidualExposureAssessment({
      snapshotCount: 2,
      includeSnapshotsPurged: false,
      scope: 'ARQUIVO_INDIVIDUAL',
    });

    const passed =
      nvmePolicy.allowedAsSanitizationProof === false &&
      sataPolicy.allowedAsSanitizationProof === false &&
      exposure.ssdOverwriteRejected === true &&
      exposure.backupsAndSnapshotsCount === 2;

    results.push({
      id: 'ZT-03',
      name: 'Política NIST SP 800-88 Rev. 2: rejeição de sobrescrita em SSD e risco de snapshots',
      passed,
      durationMs: Math.round((performance.now() - t0) * 10) / 10,
      details: passed
        ? 'Sobrescrita repetida rejeitada como prova para SSD; snapshots e blocos remapeados contabilizados.'
        : 'Falha na política de avaliação de mídia SSD/snapshots.',
    });
  }

  // Teste 4: Proteção contra interrupção e recuperação via Write-Ahead Journal
  {
    const t0 = performance.now();
    const journal: ZeroTraceJournalEntry[] = [
      {
        journalId: 'jr-100',
        vaultId: 'tst-v1',
        scope: 'ARQUIVO_INDIVIDUAL',
        targetId: 'arq-interrompido',
        targetLabel: 'contrato.pdf',
        state: 'KEYS_DESTROYED',
        startedAt: new Date().toISOString(),
        updatedAt: new Date().toISOString(),
      },
      {
        journalId: 'jr-101',
        vaultId: 'tst-v1',
        scope: 'ARQUIVO_INDIVIDUAL',
        targetId: 'arq-ok',
        targetLabel: 'nota.txt',
        state: 'COMMITTED',
        startedAt: new Date().toISOString(),
        updatedAt: new Date().toISOString(),
      },
    ];

    const pending = findIncompleteJournalEntries(journal);
    const passed = pending.length === 1 && pending[0].journalId === 'jr-100';

    results.push({
      id: 'ZT-04',
      name: 'Detecção e recuperação de operação interrompida (Write-Ahead Journal)',
      passed,
      durationMs: Math.round((performance.now() - t0) * 10) / 10,
      details: passed
        ? 'Transação interrompida em KEYS_DESTROYED detectada com precisão para conclusão idempotente.'
        : 'Falha na detecção de transações interrompidas no journal.',
    });
  }

  // Teste 5: Bloqueio de destruição acidental e honestidade de evidência em unidade não comprovável
  {
    const t0 = performance.now();
    const mockRootDevice: DetectedStorageDevice = {
      id: 'nvme0n1',
      devicePath: '/dev/nvme0n1',
      model: 'NVMe SSD Contêiner/Sistema',
      transport: 'NVMe',
      mediaKind: 'SSD/NVMe',
      sizeBytes: 128 * 1024 ** 3,
      rotational: false,
      isMounted: true,
      mountPoints: ['/'],
      isSystemRoot: true,
      remappedBlocksRisk: 'Blocos remapeados exigem NVMe Sanitize nativo.',
      capabilities: [
        {
          operation: 'NVME_SANITIZE',
          label: 'NVMe Sanitize',
          nistCategory: 'Purge',
          supportStatus: 'BLOQUEADO_UNIDADE_MONTADA',
          reason: 'Unidade montada como raiz.',
        },
      ],
      canProveSanitization: false,
      nonProvableReasons: ['Unidade montada como raiz', 'Sem privilégio root'],
    };

    const decision = canExecuteDeviceSanitization(mockRootDevice, 'NVME_SANITIZE', false);
    const passed = !decision.allowed && decision.blockingReasons.length >= 2;

    results.push({
      id: 'ZT-05',
      name: 'Bloqueio de unidade montada e não-afirmação sem evidências',
      passed,
      durationMs: Math.round((performance.now() - t0) * 10) / 10,
      details: passed
        ? `Execução bloqueada com ${decision.blockingReasons.length} restrições explícitas sem falso positivo.`
        : 'Falha: unidade protegida não foi bloqueada.',
    });
  }

  // Teste 6: Integridade, assinatura ML-DSA-87 e ausência de segredos no relatório NIST
  {
    const t0 = performance.now();
    try {
      const report = await finalizeSignedSanitizationReport(
        {
          reportId: 'rep-test-001',
          standard: 'NIST SP 800-88 Rev. 2',
          nistMethod: 'Purge',
          scope: 'ARQUIVO_INDIVIDUAL',
          outcomeStatus: 'COMPROVADO_CRIPTOGRAFICAMENTE',
          proven: true,
          vaultId: 'tst-v1',
          vaultName: 'Cofre Teste',
          targetIdentifier: 'arq-123',
          targetDescription: 'documento.pdf',
          executedAt: new Date().toISOString(),
          adminAuthorizationVerified: true,
          explicitConfirmationVerified: true,
          stepsExecuted: ['DEK zeroizada', 'Payload removido', 'Metadados atualizados'],
          unverifiedOrBlockedFactors: [],
          residualExposure: buildResidualExposureAssessment({
            snapshotCount: 0,
            scope: 'ARQUIVO_INDIVIDUAL',
          }),
          journalId: 'jr-test-001',
        },
        dsa.secretKey
      );

      const check = await verifySanitizationReport(report, dsa.publicKey);
      const passed = check.hashValid && check.signatureValid === true && check.noSecretsLeaked;

      results.push({
        id: 'ZT-06',
        name: 'Verificação SHA-256, assinatura ML-DSA-87 e ausência de segredos no relatório',
        passed,
        durationMs: Math.round((performance.now() - t0) * 10) / 10,
        details: passed
          ? 'Relatório NIST SP 800-88 Rev. 2 autenticado por ML-DSA-87 e livre de chaves privadas.'
          : 'Falha na integridade ou assinatura do relatório.',
      });
    } catch (err) {
      results.push({
        id: 'ZT-06',
        name: 'Verificação SHA-256, assinatura ML-DSA-87 e ausência de segredos no relatório',
        passed: false,
        durationMs: Math.round((performance.now() - t0) * 10) / 10,
        details: (err as Error).message,
      });
    }
  }

  // Teste 7: Defesa Hidra (+2 camadas PQC sobre tentativa de quebra) e decifragem legítima LIFO
  {
    const t0 = performance.now();
    try {
      const sealed = await sealFileHybridPqc({
        fileId: 'tst-hydra',
        vaultId: 'tst-v1',
        name: 'alvo-protegido.txt',
        mimeType: 'text/plain',
        category: 'credencial',
        tags: [],
        plaintext: new TextEncoder().encode('SEGREDO-PROTEGIDO-PELA-DEFESA-HIDRA'),
        keyVersion: 1,
        kemPublicKey: kem.publicKey,
        dsaSecretKey: dsa.secretKey,
      });

      const layer1 = await wrapEnvelopeWithPqcLayer(
        sealed.payload.ciphertextEnvelope,
        kem.publicKey,
        1,
        'Tentativa de quebra #1'
      );
      const layer2 = await wrapEnvelopeWithPqcLayer(
        layer1.outerEnvelope,
        kem.publicKey,
        2,
        'Tentativa de quebra #2'
      );

      const hydraPayload = {
        ...sealed.payload,
        ciphertextEnvelope: layer2.outerEnvelope,
        onionLayers: [layer1.layer, layer2.layer],
      };

      // Sem descascar as camadas Hidra, a decifragem direta do envelope externo deve falhar
      let directBypassBlocked = false;
      try {
        await openFileHybridPqc(
          { ...hydraPayload, onionLayers: [] },
          kem.secretKey,
          dsa.publicKey
        );
      } catch {
        directBypassBlocked = true;
      }

      // Descasca e decifra legitimamente
      const opened = await openFileHybridPqc(hydraPayload, kem.secretKey, dsa.publicKey);
      const decoded = new TextDecoder().decode(opened.plaintext);
      const recovered =
        directBypassBlocked &&
        opened.peeledReactiveLayers === 2 &&
        opened.integrityValid &&
        opened.signatureValid &&
        decoded === 'SEGREDO-PROTEGIDO-PELA-DEFESA-HIDRA';

      // Valida também peelReactiveOnionLayers diretamente
      const peeledDirect = await peelReactiveOnionLayers(
        layer2.outerEnvelope,
        [layer1.layer, layer2.layer],
        kem.secretKey
      );
      const directIvOk = peeledDirect.ivB64 === sealed.payload.ciphertextEnvelope.ivB64;

      results.push({
        id: 'ZT-07',
        name: 'Defesa Hidra (+2 camadas ML-KEM-1024 + AES-256-GCM por tentativa)',
        passed: recovered && directIvOk,
        durationMs: Math.round((performance.now() - t0) * 10) / 10,
        details:
          recovered && directIvOk
            ? 'Camadas reativas empilhadas bloquearam decifragem direta e foram removidas em ordem LIFO para o proprietário.'
            : 'Falha ao validar empilhamento ou remoção LIFO das camadas Hidra.',
      });
    } catch (err) {
      results.push({
        id: 'ZT-07',
        name: 'Defesa Hidra (+2 camadas ML-KEM-1024 + AES-256-GCM por tentativa)',
        passed: false,
        durationMs: Math.round((performance.now() - t0) * 10) / 10,
        details: (err as Error).message,
      });
    }
  }

  // Teste 8: Cifragem ponta a ponta de componente do programa (QuantumShield + ML-DSA-87)
  {
    const t0 = performance.now();
    try {
      const sampleComponent = {
        module: 'Metadados',
        entries: ['chave-a', 'chave-b'],
        counter: 42,
      };
      const sealedComp = await sealComponentPqc(
        'Metadados',
        sampleComponent,
        kem.publicKey,
        dsa.secretKey,
        2
      );
      const opened = await openComponentPqc<typeof sampleComponent>(
        sealedComp,
        kem.secretKey,
        dsa.publicKey
      );

      let tamperRejected = false;
      try {
        await openComponentPqc<typeof sampleComponent>(
          { ...sealedComp, payloadSha256: '0'.repeat(64) },
          kem.secretKey,
          dsa.publicKey
        );
      } catch {
        // Caso não lance exceção, signatureValid será false
      }
      const tamperedCheck = await openComponentPqc<typeof sampleComponent>(
        { ...sealedComp, payloadSha256: '0'.repeat(64) },
        kem.secretKey,
        dsa.publicKey
      ).catch(() => ({ signatureValid: false, integrityValid: false }));
      tamperRejected = !tamperedCheck.signatureValid || !tamperedCheck.integrityValid;

      const passed =
        sealedComp.layersCount === 2 &&
        opened.signatureValid &&
        opened.integrityValid &&
        opened.data.counter === 42 &&
        tamperRejected;

      results.push({
        id: 'ZT-08',
        name: 'Blindagem ponta a ponta de componente (QuantumShield multi-camada)',
        passed,
        durationMs: Math.round((performance.now() - t0) * 10) / 10,
        details: passed
          ? 'Componente cifrado ponta a ponta em 2 camadas ML-KEM-1024 + AES-256-GCM + ML-DSA-87; adulteração rejeitada.'
          : 'Falha na verificação de componente blindado.',
      });
    } catch (err) {
      results.push({
        id: 'ZT-08',
        name: 'Blindagem ponta a ponta de componente (QuantumShield multi-camada)',
        passed: false,
        durationMs: Math.round((performance.now() - t0) * 10) / 10,
        details: (err as Error).message,
      });
    }
  }

  // Teste 9: Preenchimento 4 KiB contra análise de tamanho e Proof-of-Work adaptativo
  {
    const t0 = performance.now();
    try {
      const tiny = new TextEncoder().encode('OI');
      const paddedA = padPlaintextBlock4K(tiny);
      const paddedB = padPlaintextBlock4K(new TextEncoder().encode('A'.repeat(200)));
      const unpadded = unpadPlaintextBlock4K(paddedA);

      const nonceB64 = 'cG93LXRlc3Qtbm9uY2UtMTIz';
      const powNonce = await solveProofOfWork(nonceB64, 10);
      const digest = new Uint8Array(
        await crypto.subtle.digest('SHA-256', new TextEncoder().encode(`${nonceB64}:${powNonce}`))
      );
      const powOk = countLeadingZeroBits(digest) >= 10;

      const passed =
        paddedA.byteLength === 4096 &&
        paddedB.byteLength === 4096 &&
        new TextDecoder().decode(unpadded) === 'OI' &&
        powOk;

      results.push({
        id: 'ZT-09',
        name: 'Preenchimento 4 KiB (anti-análise de tamanho) e Proof-of-Work SHA-256',
        passed,
        durationMs: Math.round((performance.now() - t0) * 10) / 10,
        details: passed
          ? 'Arquivos de 2 B e 200 B uniformizados em blocos aleatórios de 4.096 B; PoW de 10 bits verificado.'
          : 'Falha no preenchimento 4 KiB ou verificação Proof-of-Work.',
      });
    } catch (err) {
      results.push({
        id: 'ZT-09',
        name: 'Preenchimento 4 KiB (anti-análise de tamanho) e Proof-of-Work SHA-256',
        passed: false,
        durationMs: Math.round((performance.now() - t0) * 10) / 10,
        details: (err as Error).message,
      });
    }
  }

  // Teste 10: Rejeição de adulteração na auditoria ML-DSA-87 e limites seguros KDF Argon2id
  {
    const t0 = performance.now();
    try {
      const e1 = await createSignedAuditEntry({
        seq: 1,
        action: 'COFRE_CRIADO',
        actor: 'AuditoriaTeste',
        details: 'Evento íntegro',
        prevHash: GENESIS_AUDIT_HASH,
        dsaSecretKey: dsa.secretKey,
      });
      const validCheck = await verifyAuditLedger([e1], dsa.publicKey);
      const tamperedCheck = await verifyAuditLedger(
        [{ ...e1, details: 'Evento adulterado por atacante' }],
        dsa.publicKey
      );
      const downgradeRejected = !validateKdfParamsBounds({
        memorySizeKiB: 1024,
        iterations: 1,
        parallelism: 1,
        hashLength: 32,
      });
      const secureKdfAccepted = validateKdfParamsBounds({
        memorySizeKiB: 32768,
        iterations: 3,
        parallelism: 1,
        hashLength: 32,
      });

      const passed =
        validCheck.valid &&
        !tamperedCheck.valid &&
        tamperedCheck.brokenLinks.includes(1) &&
        downgradeRejected &&
        secureKdfAccepted;

      results.push({
        id: 'ZT-10',
        name: 'Detecção de adulteração ML-DSA-87 na auditoria e bloqueio de downgrade Argon2id',
        passed,
        durationMs: Math.round((performance.now() - t0) * 10) / 10,
        details: passed
          ? 'Adulteração no livro-razão e tentativa de rebaixamento do Argon2id bloqueadas.'
          : 'Falha na detecção de adulteração de auditoria ou limites KDF.',
      });
    } catch (err) {
      results.push({
        id: 'ZT-10',
        name: 'Detecção de adulteração ML-DSA-87 na auditoria e bloqueio de downgrade Argon2id',
        passed: false,
        durationMs: Math.round((performance.now() - t0) * 10) / 10,
        details: (err as Error).message,
      });
    }
  }

  // Teste 11: Cifragem integral de pasta opaca e contêineres .qbin (ML-KEM-1024 + AES-256-GCM + Defesa Hidra)
  {
    const t0 = performance.now();
    try {
      const sealed = await sealFileHybridPqc({
        fileId: 'arq-sigiloso-pasta-01',
        vaultId: 'tst-v1',
        name: 'contrato-ultrasecreto.pdf',
        mimeType: 'application/pdf',
        category: 'documento',
        tags: [],
        plaintext: new TextEncoder().encode('CONTEUDO-COMPLETO-EM-PASTA-OPACA'),
        keyVersion: 1,
        kemPublicKey: kem.publicKey,
        dsaSecretKey: dsa.secretKey,
      });

      const container = await sealFolderContainerPqc(
        sealed.payload,
        kem.publicKey,
        'COFRE-FOLDER-ITEM-v2'
      );

      const serialized = JSON.stringify(container);
      const hidesPlaintextMeta =
        !serialized.includes('arq-sigiloso-pasta-01') &&
        !serialized.includes(sealed.payload.sha256Hex) &&
        !serialized.includes('wrappedDek') &&
        container.format === 'COFRE-FOLDER-PQ-v2';

      // Empilha +2 camadas Hidra diretamente sobre o contêiner de pasta
      const l1 = await wrapEnvelopeWithPqcLayer(
        container.outerEnvelope,
        kem.publicKey,
        2,
        'Tentativa na pasta #1'
      );
      const l2 = await wrapEnvelopeWithPqcLayer(
        l1.outerEnvelope,
        kem.publicKey,
        3,
        'Tentativa na pasta #2'
      );
      const hydraContainer = {
        ...container,
        outerEnvelope: l2.outerEnvelope,
        layers: [...container.layers, l1.layer, l2.layer],
      };

      // Sem a chave secreta ML-KEM-1024 correta, o contêiner deve recusar abertura
      const wrongKem = generateMlKem1024KeyPair();
      let wrongKeyRejected = false;
      try {
        await openFolderContainerPqc(hydraContainer, wrongKem.secretKey);
      } catch {
        wrongKeyRejected = true;
      } finally {
        zeroize(wrongKem.secretKey);
      }

      // Proprietário descasca as camadas do contêiner em LIFO e recupera o arquivo original
      const { data: openedPayload, peeledLayers } = await openFolderContainerPqc<
        typeof sealed.payload
      >(hydraContainer, kem.secretKey);
      const openedFile = await openFileHybridPqc(
        openedPayload,
        kem.secretKey,
        dsa.publicKey
      );
      const decoded = new TextDecoder().decode(openedFile.plaintext);

      const passed =
        hidesPlaintextMeta &&
        wrongKeyRejected &&
        peeledLayers === 3 &&
        openedFile.integrityValid &&
        openedFile.signatureValid &&
        decoded === 'CONTEUDO-COMPLETO-EM-PASTA-OPACA';

      results.push({
        id: 'ZT-11',
        name: 'Cifragem integral de pasta opaca e contêineres .qbin (ML-KEM-1024 + Hidra LIFO)',
        passed,
        durationMs: Math.round((performance.now() - t0) * 10) / 10,
        details: passed
          ? 'Contêiner COFRE-FOLDER-PQ-v2 ocultou IDs, hashes e estrutura no disco, rejeitou chave alheia e preservou recuperação após +2 camadas Hidra.'
          : 'Falha ao validar selagem de pasta opaca ou abertura LIFO do contêiner.',
      });
    } catch (err) {
      results.push({
        id: 'ZT-11',
        name: 'Cifragem integral de pasta opaca e contêineres .qbin (ML-KEM-1024 + Hidra LIFO)',
        passed: false,
        durationMs: Math.round((performance.now() - t0) * 10) / 10,
        details: (err as Error).message,
      });
    }
  }

  // Teste 12: Escudo Anti-Malware, Vírus, Executáveis Disfarçados e Integridade de Runtime
  {
    const t0 = performance.now();
    try {
      const eicar = createSafeEicarTestSample();
      const eicarScan = await scanBufferForMalware(eicar);

      const disguised = createSafeDisguisedBinarySample();
      const disguisedScan = await scanBufferForMalware(disguised);

      const svgMalware = await scanBufferForMalware({
        name: 'icone.svg',
        mimeType: 'image/svg+xml',
        bytes: new TextEncoder().encode('<svg onload="fetch(\'https://evil.test\')"><script>alert(1)</script></svg>'),
      });

      const doubleExt = await scanBufferForMalware({
        name: 'boleto.pdf.exe',
        mimeType: 'application/octet-stream',
        bytes: new TextEncoder().encode('teste'),
      });

      const cleanDoc = await scanBufferForMalware({
        name: 'relatorio.txt',
        mimeType: 'text/plain',
        bytes: new TextEncoder().encode('Relatório financeiro confidencial sem ameaças.'),
      });

      const rt = inspectRuntimeIntegrity();

      const passed =
        eicarScan.blocked &&
        disguisedScan.blocked &&
        svgMalware.blocked &&
        doubleExt.blocked &&
        cleanDoc.clean &&
        !cleanDoc.blocked &&
        rt.intact;

      results.push({
        id: 'ZT-12',
        name: 'Escudo Anti-Malware, Anti-Vírus e Integridade de Runtime',
        passed,
        durationMs: Math.round((performance.now() - t0) * 10) / 10,
        details: passed
          ? 'EICAR, binário PE/MZ disfarçado de PDF, SVG com <script> e extensão dupla .pdf.exe bloqueados; documento limpo e runtime íntegro aprovados.'
          : 'Falha ao detectar amostra maliciosa ou validar integridade do runtime.',
      });
    } catch (err) {
      results.push({
        id: 'ZT-12',
        name: 'Escudo Anti-Malware, Anti-Vírus e Integridade de Runtime',
        passed: false,
        durationMs: Math.round((performance.now() - t0) * 10) / 10,
        details: (err as Error).message,
      });
    }
  }

  // Teste 13: Reconstrução Shamir GF(256) (limiar exato, excesso, abaixo do limiar, duplicado e adulterado)
  {
    const t0 = performance.now();
    try {
      const secret = randomBytes(32);
      const secretHex = bytesToHex(secret);
      const shares = await splitSecretShamir(secret, 'tst-shamir', 3, 5);
      const tokens = shares.map((s) => s.token);

      const okExact = await reconstructSecretShamir(tokens.slice(0, 3));
      const okExcess = await reconstructSecretShamir(tokens.slice(1, 5));

      let belowRejected = false;
      try {
        await reconstructSecretShamir(tokens.slice(0, 2));
      } catch {
        belowRejected = true;
      }

      let dupRejected = false;
      try {
        await reconstructSecretShamir([tokens[0], tokens[0], tokens[1]]);
      } catch {
        dupRejected = true;
      }

      let tamperedRejected = false;
      try {
        const flipped = tokens[0].slice(0, -1) + (tokens[0].endsWith('0') ? '1' : '0');
        await reconstructSecretShamir([flipped, tokens[1], tokens[2]]);
      } catch {
        tamperedRejected = true;
      }

      const passed =
        bytesToHex(okExact.secret) === secretHex &&
        bytesToHex(okExcess.secret) === secretHex &&
        belowRejected &&
        dupRejected &&
        tamperedRejected;
      zeroize(secret);

      results.push({
        id: 'ZT-13',
        name: 'Recuperação Shamir GF(256) (limiar exato, excesso e rejeição de fraude)',
        passed,
        durationMs: Math.round((performance.now() - t0) * 10) / 10,
        details: passed
          ? 'Reconstrução 3-de-5 e 4-de-5 exatas; menos de K fragmentos, duplicatas e checksum adulterado rejeitados.'
          : 'Falha na validação de reconstrução Shamir GF(256).',
      });
    } catch (err) {
      results.push({
        id: 'ZT-13',
        name: 'Recuperação Shamir GF(256) (limiar exato, excesso e rejeição de fraude)',
        passed: false,
        durationMs: Math.round((performance.now() - t0) * 10) / 10,
        details: (err as Error).message,
      });
    }
  }

  // Teste 14: Fuzzing de AES-256-GCM (IV/tag/AAD) e validação estrita de schemas
  {
    const t0 = performance.now();
    try {
      const key = randomBytes(32);
      const env = await encryptAes256Gcm(new TextEncoder().encode('DADO-GCM-ESTRITO'), key, 'COFRE-FUZZ');
      const roundtrip = await decryptAes256Gcm(env, key);

      let shortIvRejected = false;
      try {
        await decryptAes256Gcm({ ...env, ivB64: 'AAAA' }, key);
      } catch {
        shortIvRejected = true;
      }
      let shortTagRejected = false;
      try {
        await decryptAes256Gcm({ ...env, ciphertextB64: 'AAAA' }, key);
      } catch {
        shortTagRejected = true;
      }
      zeroize(key);

      const badEnvSchema = !isValidAesGcmEnvelopeStrict({ algorithm: 'AES-256-GCM', ivB64: 'AAAA', ciphertextB64: 'AAAA' });
      const badKdfDowngrade = !isValidKdfParamsStrict({ ...DEFAULT_ARGON2ID_PARAMS, memorySizeKiB: 4096 });
      const badAuditFuture = !validateAuditEntrySchema({
        id: 'aud-1-abcdef01',
        seq: 1,
        timestamp: new Date(Date.now() + 3600_000).toISOString(),
        action: 'ACAO_INEXISTENTE',
        actor: 'Fuzz',
        details: 'x',
        prevHash: '0'.repeat(64),
        entryHash: '0'.repeat(64),
        signatureB64: 'SYSTEM_EVENT',
      }).valid;
      const badManifest = !validateChunkManifestSchema({ format: 'INVALIDO' }).valid;

      const passed =
        new TextDecoder().decode(roundtrip) === 'DADO-GCM-ESTRITO' &&
        shortIvRejected &&
        shortTagRejected &&
        badEnvSchema &&
        badKdfDowngrade &&
        badAuditFuture &&
        badManifest;

      results.push({
        id: 'ZT-14',
        name: 'Fuzzing AES-256-GCM (IV/tag) e validação estrita de schemas',
        passed,
        durationMs: Math.round((performance.now() - t0) * 10) / 10,
        details: passed
          ? 'IV truncado, tag ausente, downgrade Argon2id, auditoria forjada e manifesto inválido bloqueados.'
          : 'Falha no fuzzing de envelopes GCM ou validadores de schema.',
      });
    } catch (err) {
      results.push({
        id: 'ZT-14',
        name: 'Fuzzing AES-256-GCM (IV/tag) e validação estrita de schemas',
        passed: false,
        durationMs: Math.round((performance.now() - t0) * 10) / 10,
        details: (err as Error).message,
      });
    }
  }

  // Teste 15: Prova ML-DSA-87 vinculada ao desafio (anti-replay) e cifragem em blocos (anti-reordenação)
  {
    const t0 = performance.now();
    try {
      const authSeed = randomBytes(32);
      const authKeys = generateMlDsa87KeyPairFromSeed(authSeed);
      zeroize(authSeed);

      const sig = signUnlockChallenge(authKeys.secretKey, 'cofre-a', 'c1', 'nonce-1', '42');
      const okSame = verifyMlDsa87(sig, buildUnlockChallengeMessage('cofre-a', 'c1', 'nonce-1', '42'), authKeys.publicKey);
      const failReplay = !verifyMlDsa87(sig, buildUnlockChallengeMessage('cofre-a', 'c2', 'nonce-2', '42'), authKeys.publicKey);
      const failCrossVault = !verifyMlDsa87(sig, buildUnlockChallengeMessage('cofre-b', 'c1', 'nonce-1', '42'), authKeys.publicKey);
      const failPow = !verifyMlDsa87(sig, buildUnlockChallengeMessage('cofre-a', 'c1', 'nonce-1', '99'), authKeys.publicKey);
      zeroize(authKeys.secretKey);

      const totalBytes = 150 * 1024; // 3 blocos de 64 KiB (último parcial)
      const original = new Uint8Array(totalBytes);
      for (let i = 0; i < totalBytes; i++) original[i] = (i * 31) & 0xff;
      const chunks = new Map<number, Uint8Array>();

      const { manifest } = await sealBlobChunkedPqc({
        fileId: 'arq-chunk-test',
        vaultId: 'cofre-a',
        name: 'grande.bin',
        mimeType: 'application/octet-stream',
        category: 'documento',
        tags: [],
        blob: new Blob([original]),
        keyVersion: 1,
        kemPublicKey: kem.publicKey,
        dsaSecretKey: dsa.secretKey,
        chunkSizeBytes: 64 * 1024,
        onChunkEncrypted: async (idx, _total, bytes) => {
          chunks.set(idx, bytes);
        },
      });

      const opened = await openBlobChunkedPqc({
        manifest,
        kemSecretKey: kem.secretKey,
        dsaPublicKey: dsa.publicKey,
        fetchEncryptedChunk: async (idx) => chunks.get(idx)!,
      });
      const rebuilt = new Uint8Array(totalBytes);
      let offset = 0;
      for (const c of opened.plaintextChunks) {
        rebuilt.set(c, offset);
        offset += c.byteLength;
      }
      const bytesMatch = rebuilt.every((b, i) => b === original[i]);

      // Troca ordem dos blocos 0 e 1 -> AAD posicional deve rejeitar
      let reorderBlocked = false;
      try {
        await openBlobChunkedPqc({
          manifest,
          kemSecretKey: kem.secretKey,
          dsaPublicKey: dsa.publicKey,
          fetchEncryptedChunk: async (idx) => chunks.get(idx === 0 ? 1 : idx === 1 ? 0 : idx)!,
        });
      } catch {
        reorderBlocked = true;
      }

      const passed =
        okSame &&
        failReplay &&
        failCrossVault &&
        failPow &&
        manifest.chunkCount === 3 &&
        opened.integrityValid &&
        opened.signatureValid &&
        bytesMatch &&
        reorderBlocked;

      results.push({
        id: 'ZT-15',
        name: 'Anti-replay ML-DSA-87 vinculado ao desafio e cifragem em blocos (AAD posicional)',
        passed,
        durationMs: Math.round((performance.now() - t0) * 10) / 10,
        details: passed
          ? 'Replay/cross-vault/PoW adulterado rejeitados; 3 blocos de 64 KiB recompostos exatamente e troca de ordem bloqueada.'
          : 'Falha na prova anti-replay ou cifragem em blocos.',
      });
    } catch (err) {
      results.push({
        id: 'ZT-15',
        name: 'Anti-replay ML-DSA-87 vinculado ao desafio e cifragem em blocos (AAD posicional)',
        passed: false,
        durationMs: Math.round((performance.now() - t0) * 10) / 10,
        details: (err as Error).message,
      });
    }
  }

  zeroize(kem.secretKey);
  zeroize(dsa.secretKey);

  return results;
}
