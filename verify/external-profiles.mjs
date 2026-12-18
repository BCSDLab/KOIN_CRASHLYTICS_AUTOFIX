import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';

const SHA = /^[a-f0-9]{40}$/;
const DIGEST = /^[a-f0-9]{64}$/;
const CLASS = /^[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)+$/;
const BASELINE_CLASS = /^[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*$/;
const paths = JSON.parse(readFileSync(new URL('../crashfix/android-patch-paths.json', import.meta.url), 'utf8'));
const exact = (pattern) => new RegExp(`^(?:${pattern})(?![\\s\\S])`);
const relative = exact(paths.relative);
const privatePart = new RegExp(paths.privatePart, 'i');
const nestedTest = new RegExp(paths.nestedTest, 'i');
const sourceRoot = new RegExp(paths.sourceRoot);
const unitFile = exact(paths.unitFile);
const regressionFile = exact(paths.regressionFile);
const fileName = (path) => path.slice(path.lastIndexOf('/') + 1);
const MAX_FILES = 16;
const androidProfile = Object.freeze({
  source: 'crashlytics',
  java: 17,
  sdk: 36,
  isSource: (path) => sourceRoot.exec(path)?.[2] === 'main' && unitFile.test(fileName(path)),
  isRegression: (path) => sourceRoot.exec(path)?.[2] === 'test' && regressionFile.test(fileName(path)),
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
    input.manifest.length > MAX_FILES ||
    !Array.isArray(tests) ||
    !tests.length ||
    tests.length >= input.manifest.length
  )
    throw new Error('Missing bounded manifest or regression tests');
  const manifestPaths = new Set();
  const modules = new Set();
  for (const entry of input.manifest) {
    if (
      !entry ||
      Object.keys(entry).sort().join(',') !== 'path,sha256' ||
      typeof entry.path !== 'string' ||
      entry.path.length > 4095 ||
      !relative.test(entry.path) ||
      entry.path.includes('..') ||
      privatePart.test(entry.path) ||
      typeof entry.sha256 !== 'string' ||
      !DIGEST.test(entry.sha256) ||
      manifestPaths.has(entry.path) ||
      !(profile.isSource(entry.path) || profile.isRegression(entry.path))
    )
      throw new Error('Forbidden manifest entry');
    if (profile.isSource(entry.path) && nestedTest.test(entry.path.slice(sourceRoot.exec(entry.path)[0].length)))
      throw new Error('Protected test path nested inside source');
    manifestPaths.add(entry.path);
    modules.add(verificationModule(entry.path));
  }
  const classes = new Set();
  const testPaths = new Set();
  for (const test of tests) {
    if (
      !test ||
      Object.keys(test).sort().join(',') !== 'className,path' ||
      typeof test.path !== 'string' ||
      !profile.isRegression(test.path) ||
      !manifestPaths.has(test.path) ||
      testPaths.has(test.path) ||
      typeof test.className !== 'string' ||
      !CLASS.test(test.className) ||
      classes.has(`${verificationModule(test.path)}:${test.className}`)
    )
      throw new Error('Invalid regression test');
    classes.add(`${verificationModule(test.path)}:${test.className}`);
    testPaths.add(test.path);
  }
  if (
    input.manifest.some((entry) => profile.isRegression(entry.path) && !testPaths.has(entry.path))
  )
    throw new Error('Undeclared regression test');
  return { profile, tests, modules, manifestSha256: manifestDigest(input.manifest) };
}

export function verificationModule(path) {
  return sourceRoot.exec(path)?.[1];
}

export function verificationTasks(name) {
  const module = name.replaceAll('/', ':');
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

export const NO_BASELINE = 'no-existing-behavior-tests:';

export function validateExternalProof(input, proof) {
  const { tests, modules, manifestSha256 } = validateExternalInput(input);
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
  if (proof.state === 'passed') {
    const absent = new Set(proof.unverifiedChecks
      .filter((check) => typeof check === 'string' && check.startsWith(NO_BASELINE))
      .map((check) => check.slice(NO_BASELINE.length)));
    const preserved = new Set();
    const regressions = new Set(tests.map(({ path, className }) => `${verificationModule(path)}:${className}`));
    const required = new Set(['relevant-static-build', ...[...regressions].map((name) => `base-fail-fixed-pass:${name}`)]);
    for (const check of proof.passedChecks) {
      if (required.delete(check)) continue;
      const match = typeof check === 'string' && /^preserved-behavior:([^:]+):([^:]+)$/.exec(check);
      if (!match || !modules.has(match[1]) || !BASELINE_CLASS.test(match[2]) || regressions.has(`${match[1]}:${match[2]}`))
        throw new Error('Invalid executed verification check');
      preserved.add(match[1]);
    }
    if (
      required.size || [...absent].some((name) => !modules.has(name) || preserved.has(name)) ||
      [...modules].some((name) => !absent.has(name) && !preserved.has(name))
    )
      throw new Error('Missing executed verification checks or invalid baseline coverage');
  }
  const excluded = ['original-apk-avd-replay', 'full-android-build'];
  if (!excluded.every((check) => proof.unverifiedChecks.includes(check) && !proof.passedChecks.includes(check)))
    throw new Error('Excluded coverage must remain unverified');
  return proof;
}
