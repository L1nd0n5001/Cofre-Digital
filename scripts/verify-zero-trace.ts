import { runIndependentZeroTraceTests } from '../src/COFRE-DIGITAL/ZeroTrace/verificationSuite';

async function main() {
  const results = await runIndependentZeroTraceTests();
  let failed = 0;

  for (const r of results) {
    const status = r.passed ? 'PASS' : 'FAIL';
    console.log(`[${status}] ${r.id} - ${r.name} (${r.durationMs} ms)`);
    console.log(`       ${r.details}`);
    if (!r.passed) failed += 1;
  }

  if (failed > 0) {
    console.error(`${failed} teste(s) falharam.`);
    process.exit(1);
  }
  console.log(`Todos os ${results.length} testes independentes passaram.`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
