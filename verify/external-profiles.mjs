import { createHash } from 'node:crypto';

const SHA = /^[a-f0-9]{40}$/;
const DIGEST = /^[a-f0-9]{64}$/;
const CLASS = /^[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)+$/;
const SAFE_PATH = /^[A-Za-z0-9_./-]+$/;
const androidProfile = Object.freeze({
  source: 'crashlytics',
  java: 17,
  sdk: 36,
  sourcePath:
    /^(?:koin|domain|data|core(?:\/[a-zA-Z0-9_-]+)?|feature\/[a-zA-Z0-9_-]+)\/src\/main\/(?:java|kotlin)\/.+\.(?:kt|java)$/,
  testPath:
    /^(?:koin|domain|data|core(?:\/[a-zA-Z0-9_-]+)?|feature\/[a-zA-Z0-9_-]+)\/src\/test\/(?:java|kotlin)\/.+(?:Test|Tests)\.(?:kt|java)$/,
});

export function manifestDigest(manifest) {
  const canonical = manifest
    .map(({ path, sha256 }) => ({ path, sha256 }))
    .sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
  return createHash('sha256').update(JSON.stringify(canonical)).digest('hex');
}

export function validateExternalInput(input, { unassembled = false } = {}) {
  const profile = androidProfile;
  if (
    input?.repository !== 'BCSDLab/KOIN_ANDROID' ||
    input.source !== profile.source ||
    typeof input.baseSha !== 'string' ||
    !SHA.test(input.baseSha) ||
    (unassembled
      ? Object.hasOwn(input, 'headSha')
      : typeof input.headSha !== 'string' || !SHA.test(input.headSha) || input.baseSha === input.headSha)
  )
    throw new Error('Invalid source binding');
  if (
    Object.keys(input).some(
      (key) => !['source', 'repository', 'baseSha', 'headSha', 'manifest', 'regression_tests'].includes(key),
    )
  )
    throw new Error('Untrusted verifier configuration');
  const tests = input.regression_tests;
  if (
    !Array.isArray(input.manifest) ||
    !input.manifest.length ||
    input.manifest.length > 100 ||
    !Array.isArray(tests) ||
    !tests.length ||
    tests.length > 20
  )
    throw new Error('Missing bounded manifest or regression tests');
  const paths = new Set();
  for (const entry of input.manifest) {
    if (
      !entry ||
      Object.keys(entry).sort().join(',') !== 'path,sha256' ||
      typeof entry.path !== 'string' ||
      !SAFE_PATH.test(entry.path) ||
      entry.path.includes('..') ||
      entry.path.split('/').some((part) => !part || part.startsWith('.')) ||
      typeof entry.sha256 !== 'string' ||
      !DIGEST.test(entry.sha256) ||
      paths.has(entry.path) ||
      !(profile.sourcePath.test(entry.path) || profile.testPath.test(entry.path))
    )
      throw new Error('Forbidden manifest entry');
    if (/(?:^|\/)src\/main(?:\/|$)/.test(entry.path) && /(?:^|\/)src\/(?:test|androidTest)(?:\/|$)/.test(entry.path))
      throw new Error('Protected test path nested inside source');
    paths.add(entry.path);
  }
  const classes = new Set();
  for (const test of tests) {
    if (
      !test ||
      Object.keys(test).sort().join(',') !== 'className,path' ||
      !profile.testPath.test(test.path) ||
      !paths.has(test.path) ||
      typeof test.className !== 'string' ||
      !CLASS.test(test.className) ||
      classes.has(test.className)
    )
      throw new Error('Invalid regression test');
    classes.add(test.className);
  }
  if (
    input.manifest.some((entry) => profile.testPath.test(entry.path) && !tests.some((test) => test.path === entry.path))
  )
    throw new Error('Undeclared regression test');
  return { profile, tests, manifestSha256: manifestDigest(input.manifest) };
}

export function verificationTasks(path) {
  const module = path.split('/src/test/')[0].replaceAll('/', ':');
  if (module === 'domain')
    return {
      test: ':domain:test',
      prepare: [':domain:classes', ':domain:testClasses', ':domain:jar'],
      build: [':domain:classes', ':domain:testClasses', ':domain:jar'],
      requiresSdk: false,
    };
  return {
    test: `:${module}:testDebugUnitTest`,
    prepare: [`:${module}:compileDebugUnitTestKotlin`, `:${module}:assembleDebug`, `:${module}:lintDebug`],
    build: [`:${module}:assembleDebug`, `:${module}:lintDebug`],
    requiresSdk: true,
  };
}

export function regressionTask(path) {
  return verificationTasks(path).test;
}

export function validateExternalProof(input, proof) {
  const { tests, manifestSha256 } = validateExternalInput(input);
  if (
    !proof ||
    proof.baseSha !== input.baseSha ||
    proof.headSha !== input.headSha ||
    proof.manifestSha256 !== manifestSha256 ||
    !['pending', 'passed', 'failed', 'unverified'].includes(proof.state) ||
    !Array.isArray(proof.passedChecks) ||
    !Array.isArray(proof.unverifiedChecks)
  )
    throw new Error('Verification proof mismatch');
  if (
    proof.state === 'passed' &&
    (!tests.every((test) => proof.passedChecks.includes(`base-fail-fixed-pass:${test.className}`)) ||
      !proof.passedChecks.some((check) => check.startsWith('preserved-behavior:')) ||
      !proof.passedChecks.includes('relevant-static-build'))
  )
    throw new Error('Missing executed verification checks');
  const excluded = ['original-apk-avd-replay', 'full-android-build'];
  if (!excluded.every((check) => proof.unverifiedChecks.includes(check) && !proof.passedChecks.includes(check)))
    throw new Error('Excluded coverage must remain unverified');
  return proof;
}
