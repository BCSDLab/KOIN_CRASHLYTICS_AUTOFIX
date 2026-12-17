import { spawnSync } from 'node:child_process';
import { createHash, randomUUID } from 'node:crypto';
import {
  chmodSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { regressionTask, validateExternalInput, verificationTasks } from './external-profiles.mjs';

const hash = (bytes) => createHash('sha256').update(bytes).digest('hex');
const childEnv = { PATH: '/usr/local/bin:/usr/bin:/bin', LANG: 'C.UTF-8', HOME: '/nonexistent' };
const gitEnv = { ...childEnv, GIT_CONFIG_NOSYSTEM: '1', GIT_NO_LAZY_FETCH: '1' };
const JUNIT_TEST = /@(?:[A-Za-z_$][\w$]*\.)*(?:Test|ParameterizedTest|RepeatedTest|TestFactory|TestTemplate|Theory)\b/;
function command(program, args, options = {}) {
  const result = spawnSync(program, args, { env: childEnv, timeout: 600_000, maxBuffer: 32 * 1024 * 1024, ...options });
  if (result.error || result.signal) throw new Error('Verification tool unavailable or timed out');
  return result;
}
function gitCommand(repository, args, options = { env: gitEnv }) {
  return command('git', ['--no-replace-objects', '-c', 'core.hooksPath=/dev/null', '-C', repository, ...args], options);
}
function git(repository, ...args) {
  const result = gitCommand(repository, args);
  if (result.status !== 0) throw new Error('Immutable source object unavailable');
  return result.stdout;
}
function tree(repository, sha) {
  const entries = new Map();
  for (const record of git(repository, 'ls-tree', '-rz', '--full-tree', sha).toString().split('\0').filter(Boolean)) {
    const match = /^(100644|100755) blob ([a-f0-9]{40})\t(.+)$/.exec(record);
    if (
      !match ||
      match[3].split('/').some((part) => !part || part === '..' || part === '.' || part === '.git') ||
      // eslint-disable-next-line no-control-regex -- 스냅샷 경로의 제어 문자를 거부한다.
      /[\x00-\x1f\\]/.test(match[3])
    )
      throw new Error('Symlink, submodule or unsafe snapshot path');
    if (
      match[3] !== '.env.example' &&
      /(?:^|\/)(?:\.env(?:\..*)?|local\.properties|[^/]+\.(?:jks|keystore|p12|pem))$/i.test(match[3])
    )
      throw new Error('Credential-bearing source snapshot requires administrator sanitization');
    entries.set(match[3], { oid: match[2], mode: match[1] });
  }
  return entries;
}
function blob(repository, entry) {
  return git(repository, 'cat-file', 'blob', entry.oid);
}
function checkOrigin(input, repository) {
  if (
    git(repository, 'remote', 'get-url', 'origin')
      .toString()
      .trim()
      .replace(/\.git$/, '') !== `https://github.com/${input.repository}`
  )
    throw new Error('Repository origin mismatch');
}
export function inspectExternalSource(input, repository) {
  const validated = validateExternalInput(input);
  checkOrigin(input, repository);
  if (gitCommand(repository, ['merge-base', '--is-ancestor', input.baseSha, input.headSha]).status !== 0)
    throw new Error('Head is not descended from base');
  const base = tree(repository, input.baseSha);
  const head = tree(repository, input.headSha);
  const changed = [...new Set([...base.keys(), ...head.keys()])]
    .filter((path) => base.get(path)?.oid !== head.get(path)?.oid || base.get(path)?.mode !== head.get(path)?.mode)
    .sort();
  if (JSON.stringify(changed) !== JSON.stringify(input.manifest.map((entry) => entry.path).sort()))
    throw new Error('Patch manifest does not match immutable head');
  for (const entry of input.manifest) {
    if (
      !head.has(entry.path) ||
      hash(blob(repository, head.get(entry.path))) !== entry.sha256 ||
      head.get(entry.path).mode !== '100644'
    )
      throw new Error('Manifest content or mode mismatch');
    if (validated.profile.testPath.test(entry.path) && base.has(entry.path))
      throw new Error('Baseline tests are protected');
    if (validated.profile.sourcePath.test(entry.path) && !base.has(entry.path))
      throw new Error('Only existing source files may be modified');
    if (
      validated.profile.testPath.test(entry.path) &&
      /\b(?:Snapshot|snapshot|toMatchSnapshot|assertSnapshot)\b/.test(blob(repository, head.get(entry.path)).toString())
    )
      throw new Error('Snapshot assertions are not independent regression evidence');
  }
  for (const test of validated.tests) {
    const source = blob(repository, head.get(test.path)).toString();
    const packageName = /\bpackage\s+([\w.`]+)/.exec(source)?.[1].replaceAll('`', '');
    const simpleName = test.className.split('.').at(-1);
    if (
      `${packageName}.${simpleName}` !== test.className ||
      !new RegExp(`\\bclass\\s+${simpleName}\\b`).test(source) ||
      !JUNIT_TEST.test(source) ||
      /(?:ProcessBuilder|Runtime\.getRuntime|java\.net|java\.nio\.file|java\.io\.File)/.test(source)
    )
      throw new Error('Regression must be an isolated JUnit class');
  }
  return { ...validated, base, head };
}

export function assembleCandidate(bundle, repository) {
  if (!bundle || Object.keys(bundle).sort().join(',') !== 'files,request') throw new Error('Invalid candidate handoff');
  const { request, files } = bundle;
  const { profile } = validateExternalInput(request, { unassembled: true });
  repository = realDirectory(repository);
  checkOrigin(request, repository);
  if (git(repository, 'rev-parse', 'HEAD').toString().trim() !== request.baseSha)
    throw new Error('Checkout does not match candidate base');
  const base = tree(repository, request.baseSha);
  const remaining = new Map(request.manifest.map(({ path, sha256 }) => [path, sha256]));
  if (!Array.isArray(files) || files.length !== remaining.size) throw new Error('Invalid candidate file list');
  for (const file of files) {
    if (
      !file ||
      Object.keys(file).sort().join(',') !== 'content,path' ||
      !remaining.has(file.path) ||
      typeof file.content !== 'string' ||
      !file.content.trim() ||
      file.content.includes('\0') ||
      Buffer.byteLength(file.content) > 200_000 ||
      hash(file.content) !== remaining.get(file.path)
    )
      throw new Error('Candidate bytes do not match manifest');
    remaining.delete(file.path);
    const existing = base.get(file.path);
    if (profile.testPath.test(file.path) ? existing : existing?.mode !== '100644')
      throw new Error('Candidate cannot replace baseline tests or change source modes');
  }

  // Plumbing writes only objects and a temporary index, without worktree writes or Git filters.
  const temporary = mkdtempSync(join(tmpdir(), 'koin-candidate-'));
  try {
    const env = {
      ...gitEnv,
      GIT_INDEX_FILE: join(temporary, 'index'),
      GIT_AUTHOR_NAME: 'Koin verifier',
      GIT_AUTHOR_EMAIL: 'verifier@example.invalid',
      GIT_AUTHOR_DATE: '2000-01-01T00:00:00Z',
      GIT_COMMITTER_NAME: 'Koin verifier',
      GIT_COMMITTER_EMAIL: 'verifier@example.invalid',
      GIT_COMMITTER_DATE: '2000-01-01T00:00:00Z',
    };
    const object = (args, input) => {
      const result = gitCommand(repository, args, { env, input });
      if (result.status !== 0) throw new Error('Cannot assemble candidate source object');
      return result.stdout.toString().trim();
    };
    object(['read-tree', request.baseSha]);
    const entries = files.map(
      ({ path, content }) => `100644 ${object(['hash-object', '-w', '--stdin'], content)}\t${path}\0`,
    );
    object(['update-index', '-z', '--index-info'], entries.join(''));
    const headSha = object(
      ['commit-tree', '--no-gpg-sign', object(['write-tree']), '-p', request.baseSha],
      'Independent verification candidate\n',
    );
    const input = { ...request, headSha };
    inspectExternalSource(input, repository);
    return input;
  } finally {
    rmSync(temporary, { recursive: true, force: true });
  }
}

function snapshot(repository, entries, destination) {
  mkdirSync(destination, { recursive: true });
  for (const [path, entry] of entries) {
    // Keep the complete tree for manifest validation; never expose this inert
    // administrator-selected credential template to Gradle or candidate code.
    if (path === '.env.example') continue;
    const file = join(destination, path);
    mkdirSync(dirname(file), { recursive: true });
    writeFileSync(file, blob(repository, entry), { mode: entry.mode === '100755' ? 0o555 : 0o444 });
  }
}
function realDirectory(path) {
  if (
    !path ||
    !lstatSync(path).isDirectory() ||
    lstatSync(path).isSymbolicLink() ||
    realpathSync(path) !== resolve(path)
  )
    throw new Error('Trusted directory must not be a symlink');
  return resolve(path);
}
function regularFiles(directory) {
  const files = [];
  for (const entry of readdirSync(directory, { withFileTypes: true })) {
    const path = join(directory, entry.name);
    if (entry.isSymbolicLink()) throw new Error('Symlink in verification reports');
    if (entry.isDirectory()) files.push(...regularFiles(path));
    else if (entry.isFile()) files.push(path);
    else throw new Error('Nonregular verification artifact');
  }
  return files;
}
export function junitEvidence(directory, className) {
  const files = regularFiles(directory).filter((path) => path.endsWith('.xml'));
  let count = 0;
  let failures = 0;
  for (const file of files) {
    if (lstatSync(file).size > 4 * 1024 * 1024) throw new Error('Oversized JUnit report');
    const xml = readFileSync(file, 'utf8');
    if (/<!DOCTYPE|<!ENTITY/i.test(xml)) throw new Error('Invalid JUnit report');
    for (const match of xml.matchAll(/<testcase\b([^>]*?)(?:\/>|>([\s\S]*?)<\/testcase>)/g)) {
      const actual = /\bclassname="([^"]+)"/.exec(match[1])?.[1];
      if (actual !== className) continue;
      count++;
      const body = match[2] ?? '';
      if (/<skipped\b|<error\b/.test(body)) throw new Error('Skipped test or setup failure');
      if (/<failure\b/.test(body)) {
        if (
          !/<failure\b[^>]*\btype="(?:org\.opentest4j\.AssertionFailedError|java\.lang\.AssertionError|org\.junit\.ComparisonFailure)"/.test(
            body,
          )
        )
          throw new Error('Failure is not a regression assertion');
        failures++;
      }
    }
  }
  if (!count) throw new Error('No executed regression assertions');
  return { count, failures };
}
const initScript = `allprojects { p ->
  p.layout.buildDirectory.set(new File('/work/build', p.path.replace(':', '_')))
  p.tasks.withType(Test).configureEach {
    maxParallelForks = 1
    reports.junitXml.outputLocation.set(new File('/out', p.path.replace(':', '_')))
  }
}
gradle.rootProject { root ->
  root.tasks.register('koinPrepareDependencies') {
    doLast {
      root.allprojects.each { p ->
        p.configurations.findAll { c ->
          def name = c.name.toLowerCase()
          c.canBeResolved && (name.endsWith('runtimeclasspath') || name.endsWith('compileclasspath') || name.endsWith('annotationprocessor') || name == 'lintclasspath')
        }.each { c -> c.resolve() }
      }
    }
  }
}
`;
function sdkMount(sdk) {
  return sdk
    ? [
        '--mount', `type=bind,src=${sdk},dst=/opt/koin-sdk,readonly`,
        '--env=ANDROID_HOME=/opt/koin-sdk',
        '--env=ANDROID_SDK_ROOT=/opt/koin-sdk',
      ]
    : [];
}

function docker(image, source, cache, output, control, tasks, { prepare = false, selectors = [], sdk } = {}) {
  const name = `koin-verify-${randomUUID()}`;
  const nonce = randomUUID();
  const script = `set -eu
mkdir -p /work/home /work/gradle
${prepare ? 'export GRADLE_USER_HOME=/cache' : 'cp -R /cache/. /work/gradle/'}
cd /src
set +e
/bin/sh ./gradlew --no-daemon --console=plain --project-cache-dir /work/project-cache --init-script /control/init.gradle "$@" > /work/gradle.log 2>&1
status=$?
set -e
${
  prepare
    ? 'exit "$status"'
    : `if find /out -type l -print -quit | grep -q .; then exit 97; fi
printf '${nonce}\\n'
find /out -type f -name '*.xml' -exec /bin/sh -ec 'for file do
  bytes=$(wc -c < "$file")
  test "$bytes" -le 4194304
  printf "REPORT\\n"
  base64 < "$file"
  printf "\\nENDREPORT\\n"
done' reports {} +
printf '${nonce}-END\\n'
exit "$status"`
}
`;
  const args = [
    'run',
    '--rm',
    '--name',
    name,
    '--pull=never',
    '--network',
    prepare ? 'bridge' : 'none',
    '--cap-drop=ALL',
    '--security-opt=no-new-privileges',
    '--pids-limit=256',
    '--memory=6g',
    '--cpus=2',
    '--read-only',
    '--user=1000:1000',
    '--tmpfs=/tmp:rw,nosuid,nodev,size=1g',
    '--tmpfs=/work:rw,nosuid,nodev,uid=1000,gid=1000,size=5g',
    '--tmpfs=/out:rw,nosuid,nodev,uid=1000,gid=1000,size=32m',
    '--mount',
    `type=bind,src=${source},dst=/src,readonly`,
    '--mount',
    `type=bind,src=${cache},dst=/cache${prepare ? '' : ',readonly'}`,
    '--mount',
    `type=bind,src=${control},dst=/control,readonly`,
    '--env=HOME=/work/home',
    '--env=GRADLE_USER_HOME=/work/gradle',
    '--env=CI=true',
    ...sdkMount(sdk),
    '--entrypoint=/bin/sh',
    image,
    '-ec',
    script,
    'verify',
    ...(prepare ? [] : ['--offline']),
    ...tasks,
    ...selectors.flatMap((className) => ['--tests', className]),
  ];
  try {
    const result = command('docker', args);
    if (!prepare) {
      const text = result.stdout.toString('utf8');
      const start = `${nonce}\n`;
      const end = `${nonce}-END\n`;
      if (!text.startsWith(start) || !text.endsWith(end)) throw new Error('Missing bounded container report transport');
      const records = text.slice(start.length, -end.length);
      let offset = 0;
      let count = 0;
      for (const match of records.matchAll(/REPORT\n([A-Za-z0-9+/=\n]*?)\nENDREPORT\n/g)) {
        if (match.index !== offset || ++count > 1000) throw new Error('Invalid container report framing');
        const encoded = match[1].replaceAll('\n', '');
        const bytes = Buffer.from(encoded, 'base64');
        if (bytes.length > 4 * 1024 * 1024 || bytes.toString('base64') !== encoded)
          throw new Error('Invalid bounded container report');
        writeFileSync(join(output, `report-${count}.xml`), bytes);
        offset += match[0].length;
      }
      if (offset !== records.length) throw new Error('Invalid container report framing');
    }
    return result.status;
  } finally {
    // A killed Docker client must not leave a candidate running after timeout.
    command('docker', ['rm', '--force', name]);
  }
}
function toolchain(image, profile, sdk) {
  const result = command('docker', [
    'run',
    '--rm',
    '--pull=never',
    '--network=none',
    '--cap-drop=ALL',
    '--security-opt=no-new-privileges',
    '--read-only',
    '--user=1000:1000',
    ...sdkMount(sdk),
    '--entrypoint=/bin/sh',
    image,
    '-ec',
    `java -version 2>&1; javac -version 2>&1; command -v cp; command -v find; command -v base64; command -v wc; command -v grep; ${profile.sdk ? 'test -r "$ANDROID_HOME/platforms/android-36/android.jar"; test -d "$ANDROID_HOME/licenses"' : 'true'}`,
  ]);
  if (result.status !== 0 || !/version "17(?:\.|")/.test(result.stdout.toString()))
    throw new Error('Approved Java 17 / SDK 36 toolchain unavailable');
}
export function runExternalVerification(input, options = {}) {
  const validated = validateExternalInput(input);
  const proof = {
    state: 'unverified',
    baseSha: input.baseSha,
    headSha: input.headSha,
    manifestSha256: validated.manifestSha256,
    passedChecks: [],
    unverifiedChecks: ['original-apk-avd-replay', 'full-android-build'],
  };
  let temporary;
  try {
    const repository = realDirectory(options.repository ?? process.env.KOIN_VERIFY_REPOSITORY_DIR);
    const inspected = inspectExternalSource(input, repository);
    const image = options.image ?? process.env.KOIN_VERIFY_IMAGE;
    if (!/^[a-zA-Z0-9./_-]+@sha256:[a-f0-9]{64}$/.test(image ?? ''))
      throw new Error('Approved immutable verifier image is not configured');
    const cache = realDirectory(options.cache ?? process.env.KOIN_VERIFY_CACHE_DIR);
    const sdkDir = options.sdk ?? process.env.KOIN_VERIFY_SDK_DIR;
    const sdk = sdkDir ? realDirectory(sdkDir) : null;
    toolchain(image, {
      ...inspected.profile,
      sdk: inspected.tests.some((test) => verificationTasks(test.path).requiresSdk) ? inspected.profile.sdk : null,
    }, sdk);
    temporary = mkdtempSync(join(tmpdir(), 'koin-independent-'));
    const control = join(temporary, 'control');
    mkdirSync(control);
    writeFileSync(join(control, 'init.gradle'), initScript);
    const baseDir = join(temporary, 'base');
    const headDir = join(temporary, 'head');
    snapshot(repository, inspected.base, baseDir);
    snapshot(repository, inspected.head, headDir);
    for (const directory of [baseDir, headDir])
      writeFileSync(
        join(directory, 'local.properties'),
        '# Credential-free offline verification; SDK comes from the approved image.\\n',
        { mode: 0o444 },
      );
    // The identical new test bytes run against both immutable implementations.
    for (const test of inspected.tests) {
      const path = join(baseDir, test.path);
      mkdirSync(dirname(path), { recursive: true });
      writeFileSync(path, blob(repository, inspected.head.get(test.path)), { mode: 0o444 });
    }
    const cacheProof = JSON.parse(readFileSync(join(cache, 'koin-verifier-cache.json'), 'utf8'));
    if (
      cacheProof.repository !== input.repository ||
      cacheProof.baseSha !== input.baseSha ||
      cacheProof.image !== image ||
      cacheProof.sdk !== sdk
    )
      throw new Error('Prepared cache source/image proof mismatch');
    for (let index = 0; index < inspected.tests.length; index++) {
      const test = inspected.tests[index];
      const task = regressionTask(test.path);
      const results = [];
      for (const [phase, source] of [
        ['base', baseDir],
        ['fixed', headDir],
      ]) {
        const output = join(temporary, `${phase}-${index}`);
        mkdirSync(output);
        chmodSync(output, 0o777);
        const status = docker(image, source, cache, output, control, [task], { sdk, selectors: [test.className] });
        const evidence = junitEvidence(output, test.className);
        results.push({ status, ...evidence });
      }
      if (results[0].status === 0 || results[0].failures < 1) {
        proof.state = 'failed';
        proof.reason = 'Regression does not fail by assertion on base';
        return proof;
      }
      if (results[1].status !== 0 || results[1].failures !== 0 || results[0].count !== results[1].count) {
        proof.state = 'failed';
        proof.reason = 'Fixed regression failed or changed executed assertions';
        return proof;
      }
      proof.passedChecks.push(`base-fail-fixed-pass:${test.className}`);
    }
    // Baseline behavior runs separately on both snapshots, without replacing tests.
    const existing = [];
    const relevantTasks = new Set(inspected.tests.map((test) => regressionTask(test.path)));
    for (const [path, entry] of inspected.base) {
      if (!inspected.profile.testPath.test(path) || !relevantTasks.has(regressionTask(path))) continue;
      const source = blob(repository, entry).toString();
      const packageName = /\bpackage\s+([\w.`]+)/.exec(source)?.[1].replaceAll('`', '');
      const name = /(?:^|\/)([^/]+)\.(?:java|kt)$/.exec(path)?.[1];
      if (!packageName || !name) {
        proof.unverifiedChecks.push(`unsupported-test-discovery:${path}`);
        continue;
      }
      const className = `${packageName}.${name}`;
      if (!JUNIT_TEST.test(source)) proof.unverifiedChecks.push(`unsupported-test-discovery:${className}`);
      else if (/\bextends\s+\w+/.test(source)) proof.unverifiedChecks.push(`inherited-test:${className}`);
      else existing.push({ className, path });
    }
    if (!existing.length) throw new Error('No existing relevant behavior tests available');
    const groups = new Map();
    for (const test of existing) {
      const task = regressionTask(test.path);
      if (!groups.has(task)) groups.set(task, []);
      groups.get(task).push(test);
    }
    let groupIndex = 0;
    for (const [task, group] of groups) {
      const results = [];
      for (const [phase, source] of [
        ['base', baseDir],
        ['fixed', headDir],
      ]) {
        const output = join(temporary, `preserved-${phase}-${groupIndex}`);
        mkdirSync(output);
        chmodSync(output, 0o777);
        const status = docker(image, source, cache, output, control, [task], {
          sdk,
          selectors: group.map((test) => test.className),
        });
        results.push({ status, evidence: group.map((test) => junitEvidence(output, test.className)) });
      }
      if (results[0].status !== 0 || results[0].evidence.some((entry) => entry.failures !== 0))
        throw new Error('Existing baseline checks could not complete offline');
      if (results[1].evidence.some((entry) => entry.failures !== 0)) {
        proof.state = 'failed';
        proof.reason = 'Fix breaks existing behavior';
        return proof;
      }
      if (
        results[1].status !== 0 ||
        results[0].evidence.some((entry, index) => entry.count !== results[1].evidence[index].count)
      )
        throw new Error('Existing behavior check execution changed or failed setup');
      proof.passedChecks.push(...group.map((test) => `preserved-behavior:${test.className}`));
      groupIndex++;
    }
    const buildTasks = [...new Set(inspected.tests.flatMap((test) => verificationTasks(test.path).build))];
    const buildOutput = join(temporary, 'build');
    mkdirSync(buildOutput);
    chmodSync(buildOutput, 0o777);
    if (docker(image, headDir, cache, buildOutput, control, buildTasks, { sdk }) !== 0)
      throw new Error('Offline relevant static build unavailable or failed');
    proof.passedChecks.push('relevant-static-build');
    proof.state = 'passed';
    return proof;
  } catch (error) {
    proof.reason = error.message;
    return proof;
  } finally {
    if (temporary) rmSync(temporary, { recursive: true, force: true });
  }
}

export function prepareExternalVerification(input, options = {}) {
  const { profile, tests } = validateExternalInput(input);
  const repository = realDirectory(options.repository ?? process.env.KOIN_VERIFY_REPOSITORY_DIR);
  const inspected = inspectExternalSource(input, repository);
  const image = options.image ?? process.env.KOIN_VERIFY_IMAGE;
  if (!/^[a-zA-Z0-9./_-]+@sha256:[a-f0-9]{64}$/.test(image ?? ''))
    throw new Error('Approved immutable verifier image is not configured');
  const cache = realDirectory(options.cache ?? process.env.KOIN_VERIFY_CACHE_DIR);
  if (readdirSync(cache).length) throw new Error('Preparation requires an empty dedicated cache');
  const sdkDir = options.sdk ?? process.env.KOIN_VERIFY_SDK_DIR;
  const sdk = sdkDir ? realDirectory(sdkDir) : null;
  toolchain(image, {
    ...profile,
    sdk: tests.some((test) => verificationTasks(test.path).requiresSdk) ? profile.sdk : null,
  }, sdk);
  const temporary = mkdtempSync(join(tmpdir(), 'koin-prepare-'));
  try {
    const source = join(temporary, 'base');
    snapshot(repository, inspected.base, source);
    writeFileSync(
      join(source, 'local.properties'),
      '# Credential-free offline verification; SDK comes from the approved image.\\n',
      { mode: 0o444 },
    );
    const control = join(temporary, 'control');
    mkdirSync(control);
    writeFileSync(join(control, 'init.gradle'), initScript);
    const output = join(temporary, 'reports');
    mkdirSync(output);
    chmodSync(output, 0o777);
    chmodSync(cache, 0o777);
    const tasks = [...new Set(tests.flatMap((test) => verificationTasks(test.path).prepare))];
    tasks.push('koinPrepareDependencies');
    if (docker(image, source, cache, output, control, tasks, { prepare: true, sdk }) !== 0)
      throw new Error('Dependency preparation failed');
    const proof = { repository: input.repository, baseSha: input.baseSha, image, sdk };
    writeFileSync(join(cache, 'koin-verifier-cache.json'), JSON.stringify(proof));
    return proof;
  } finally {
    rmSync(temporary, { recursive: true, force: true });
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const args = process.argv.slice(2);
  const mode = ['--assemble', '--prepare'].includes(args[0]) ? args.shift() : null;
  const inputPath = args[0] === '--input' ? args[1] : args[0];
  const outputPath = args[0] === '--input' && args[2] === '--output' ? args[3] : args[1];
  if (!inputPath || !outputPath || args.length !== (args[0] === '--input' ? 4 : 2))
    throw new Error('Usage: external-verify.mjs [--assemble|--prepare] --input FILE --output FILE');
  const input = JSON.parse(readFileSync(inputPath, 'utf8'));
  const result =
    mode === '--assemble'
      ? assembleCandidate(input, process.env.KOIN_VERIFY_REPOSITORY_DIR)
      : mode === '--prepare'
        ? prepareExternalVerification(input)
        : runExternalVerification(input);
  writeFileSync(outputPath, `${JSON.stringify(result)}\n`, { mode: 0o600 });
}
