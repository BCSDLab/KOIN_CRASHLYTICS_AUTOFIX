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
import { NO_BASELINE, validateExternalInput, validateExternalProof, verificationModule, verificationTasks } from './external-profiles.mjs';

const hash = (bytes) => createHash('sha256').update(bytes).digest('hex');
const childEnv = { PATH: '/usr/local/bin:/usr/bin:/bin', LANG: 'C.UTF-8', HOME: '/nonexistent' };
const gitEnv = { ...childEnv, GIT_CONFIG_NOSYSTEM: '1', GIT_NO_LAZY_FETCH: '1' };
const JUNIT_TEST = /@(?:[A-Za-z_$][\w$]*\.)*(?:Test|ParameterizedTest|RepeatedTest|TestFactory|TestTemplate|Theory)\b/;
const DOC_SYMLINK = /^(?:AGENTS\.md|GEMINI\.md|\.(?:claude|codex)\/skills\/[A-Za-z0-9_-]+)$/;
const budget = JSON.parse(readFileSync(new URL('../crashfix/verification-budget.json', import.meta.url), 'utf8'));
function command(program, args, options = {}) {
  const result = spawnSync(program, args, { env: childEnv, timeout: 30_000, maxBuffer: 32 * 1024 * 1024, ...options });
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
    const match = /^(100644|100755|120000) blob ([a-f0-9]{40})\t(.+)$/.exec(record);
    if (
      !match ||
      (match[1] === '120000' && !DOC_SYMLINK.test(match[3])) ||
      match[3].split('/').some((part) => !part || part === '..' || part === '.' || part === '.git') ||
      // eslint-disable-next-line no-control-regex -- 스냅샷 경로의 제어 문자를 거부한다.
      /[\x00-\x1f\\]/.test(match[3])
    )
      throw new Error('Symlink, submodule or unsafe snapshot path');
    if (
      match[3] !== '.env.example' &&
      /(?:^|\/)(?:\.env(?:\..*)?|local\.properties|google-services\.json|[^/]+\.(?:jks|keystore|p12|pem))$/i.test(match[3])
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
    if (validated.profile.isRegression(entry.path) && base.has(entry.path))
      throw new Error('Baseline tests are protected');
    if (validated.profile.isSource(entry.path) && !base.has(entry.path))
      throw new Error('Only existing source files may be modified');
    if (
      validated.profile.isRegression(entry.path) &&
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
    if (profile.isRegression(file.path) ? existing : existing?.mode !== '100644')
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

function snapshot(repository, entries, destination, modules) {
  mkdirSync(destination, { recursive: true });
  for (const [path, entry] of entries) {
    // Compare documentation links and the credential template in Git, but never materialize them.
    if (entry.mode === '120000' || path === '.env.example') continue;
    const file = join(destination, path);
    mkdirSync(dirname(file), { recursive: true });
    writeFileSync(file, blob(repository, entry), { mode: entry.mode === '100755' ? 0o555 : 0o444 });
  }
  if (modules.has('koin')) {
    // Offline debug builds need generated resources, not a real Firebase project.
    const file = join(destination, 'koin/src/debug/google-services.json');
    mkdirSync(dirname(file), { recursive: true });
    writeFileSync(file, JSON.stringify({
      project_info: { project_number: '000000000000', project_id: 'offline-verifier' },
      client: [{
        client_info: {
          mobilesdk_app_id: '1:000000000000:android:0000000000000000',
          android_client_info: { package_name: 'in.koreatech.koin.dev' },
        },
        api_key: [{ current_key: 'unused-offline-verifier' }],
      }],
      configuration_version: '1',
    }), { flag: 'wx', mode: 0o444 });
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
export function junitResults(directory, selected = null) {
  const results = new Map();
  for (const file of regularFiles(directory)) {
    if (!file.endsWith('.xml')) continue;
    if (lstatSync(file).size > 4 * 1024 * 1024) throw new Error('Oversized JUnit report');
    const xml = readFileSync(file, 'utf8');
    if (/<!DOCTYPE|<!ENTITY/i.test(xml)) throw new Error('Invalid JUnit report');
    for (const match of xml.matchAll(/<testcase\b([^>]*?)(?:\/>|>([\s\S]*?)<\/testcase>)/g)) {
      const actual = /\bclassname="([^"]+)"/.exec(match[1])?.[1];
      if (selected && !selected.has(actual)) continue;
      const name = /\bname="([^"]+)"/.exec(match[1])?.[1];
      if (!actual || !name) throw new Error('Missing JUnit test identity');
      const result = results.get(actual) ?? { cases: [], failures: 0 };
      result.cases.push(name);
      const body = match[2] ?? '';
      if (/<skipped\b|<error\b/.test(body)) throw new Error('Skipped test or setup failure');
      if (/<failure\b/.test(body)) {
        if (
          !/<failure\b[^>]*\btype="(?:org\.opentest4j\.AssertionFailedError|java\.lang\.AssertionError|org\.junit\.ComparisonFailure)"/.test(body)
        )
          throw new Error('Failure is not a regression assertion');
        result.failures++;
      }
      results.set(actual, result);
    }
  }
  if (selected && [...selected].some((name) => !results.has(name)))
    throw new Error('No executed regression assertions for a selected class');
  for (const result of results.values()) result.cases.sort();
  return results;
}
const initScript = `import java.nio.file.Files
import java.nio.file.LinkOption
import org.gradle.api.tasks.testing.junit.JUnitOptions
import org.gradle.api.tasks.testing.junitplatform.JUnitPlatformOptions

def baseline = System.getenv('KOIN_VERIFY_BASELINE') == '1'
def emptySuites = [] as Set
allprojects { p ->
  p.layout.buildDirectory.set(new File('/work/build', p.path.replace(':', '_')))
  p.tasks.withType(Test).configureEach {
    maxParallelForks = 1
    if (!gradle.startParameter.taskNames.contains(path)) return
    // The proof requires fresh test execution; keep the build cache for compilation.
    outputs.upToDateWhen { false }
    if (baseline) {
      def testPath = path
      afterSuite { suite, result ->
        if (suite.parent == null && result.resultType == TestResult.ResultType.SUCCESS && result.testCount == 0) {
          emptySuites.add(testPath)
        }
      }
    }
  }
}
gradle.taskGraph.afterTask { task, state ->
  if (!(task instanceof Test) || !gradle.startParameter.taskNames.contains(task.path)) return
  // Android plugins can set the destination after the init script configures the task.
  // Failed assertions produce XML too; copy it before Gradle exits.
  if (!state.skipped && state.didWork) {
    def report = task.reports.junitXml
    def reports = report.outputLocation.get().asFile.toPath().toAbsolutePath().normalize()
    if (report.required.get() && Files.exists(reports)) {
      if (!reports.startsWith('/work/build') || reports.toRealPath() != reports) {
        throw new GradleException('JUnit destination is outside the isolated build or uses a symlink')
      }
      int count = 0
      Files.newDirectoryStream(reports, 'TEST-*.xml').withCloseable { entries ->
        entries.each { file ->
          if (!Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS) || Files.size(file) > 4194304 || ++count > 1000) {
            throw new GradleException('Invalid or oversized JUnit report')
          }
          Files.copy(file, new File("/out/report-\${count}.xml").toPath())
        }
      }
      new File('/out/junit-complete').createNewFile()
    }
  }
  if (!baseline || state.failure) return
  if (!state.noSource && (state.skipped || !state.didWork || !emptySuites.contains(task.path))) return
  // A filtered suite that ran zero tests does not establish an empty baseline.
  if (task.includes || task.excludes || task.filter.includePatterns || task.filter.excludePatterns) return
  def compiledClasses = task.testClassesDirs.asFileTree.matching { include '**/*.class' }.files
  if (!task.candidateClassFiles.files.containsAll(compiledClasses)) return
  def options = task.options
  if (options instanceof JUnitPlatformOptions) {
    if (options.includeEngines || options.excludeEngines || options.includeTags || options.excludeTags) return
  } else if (options instanceof JUnitOptions) {
    if (options.includeCategories || options.excludeCategories) return
  } else if (!state.noSource) {
    return
  }
  new File('/out/no-baseline-tests').createNewFile()
}
if (System.getenv('KOIN_VERIFY_PREPARE') == '1') {
  allprojects { p ->
    def prefix = p.path == ':' ? ':' : p.path + ':'
    if (!gradle.startParameter.taskNames.contains(prefix + 'koinPrepareTestRuntime')) return
    p.tasks.register('koinPrepareTestRuntime') {
      def test = p.tasks.named(p.path == ':domain' ? 'test' : 'testDebugUnitTest', Test)
      dependsOn { test.get().classpath }
      inputs.files(test.map { it.classpath })
      doLast {}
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

function docker(image, source, cache, output, control, tasks, { prepare = false, test = false, selectors = [], sdk } = {}) {
  const baseline = test && !selectors.length;
  const timeoutSeconds = prepare ? budget.prepare_seconds
    : baseline ? budget.baseline_seconds
    : test ? budget.regression_seconds : budget.build_seconds;
  const name = `koin-verify-${randomUUID()}`;
  const nonce = randomUUID();
  const script = `set -eu
mkdir -p /work/home /work/gradle
${prepare ? 'export GRADLE_USER_HOME=/cache' : 'cp -R /cache/. /work/gradle/'}
cd /src
set +e
/bin/sh ./gradlew --no-daemon --no-configuration-cache --no-problems-report --max-workers=2 --console=plain \\
  -Pkotlin.project.persistent.dir=/work/kotlin --project-cache-dir /work/project-cache \\
  --init-script /control/init.gradle "$@" > /work/gradle.log 2>&1
status=$?
set -e
${
  prepare
    ? 'exit "$status"'
    : `if find /out -type l -print -quit | grep -q .; then exit 97; fi
printf '${nonce}\\n'
if test -f /out/no-baseline-tests; then printf "NO-BASELINE-TESTS\\n"; fi
if test -f /out/junit-complete; then
find /out -type f -name '*.xml' -exec /bin/sh -ec 'for file do
  bytes=$(wc -c < "$file")
  test "$bytes" -le 4194304
  printf "REPORT\\n"
  base64 < "$file"
  printf "\\nENDREPORT\\n"
done' reports {} +
fi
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
    // Room's SQLite JDBC driver extracts a native library during KSP.
    '--tmpfs=/sqlite-native:rw,exec,nosuid,nodev,uid=1000,gid=1000,mode=0700,size=32m',
    '--tmpfs=/work:rw,nosuid,nodev,uid=1000,gid=1000,size=5g',
    '--tmpfs=/out:rw,nosuid,nodev,uid=1000,gid=1000,size=32m',
    '--mount',
    `type=bind,src=${source},dst=/src,readonly`,
    '--mount',
    `type=bind,src=${cache},dst=/cache${prepare ? '' : ',readonly'}`,
    '--mount',
    `type=bind,src=${control},dst=/control,readonly`,
    '--env=HOME=/work/home',
    '--env=ANDROID_USER_HOME=/work/home/.android',
    '--env=JAVA_TOOL_OPTIONS=-XX:ActiveProcessorCount=2 -Duser.home=/work/home -Dorg.sqlite.tmpdir=/sqlite-native',
    '--env=GRADLE_USER_HOME=/work/gradle',
    '--env=CI=true',
    ...(prepare ? ['--env=KOIN_VERIFY_PREPARE=1'] : baseline ? ['--env=KOIN_VERIFY_BASELINE=1'] : []),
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
    const result = command('docker', args, { timeout: timeoutSeconds * 1_000 });
    let noBaselineTests = false;
    if (!prepare) {
      const text = result.stdout.toString('utf8');
      const start = `${nonce}\n`;
      const end = `${nonce}-END\n`;
      if (!text.startsWith(start) || !text.endsWith(end)) throw new Error('Missing bounded container report transport');
      let records = text.slice(start.length, -end.length);
      const emptyBaseline = 'NO-BASELINE-TESTS\n';
      if (records.startsWith(emptyBaseline)) {
        noBaselineTests = true;
        records = records.slice(emptyBaseline.length);
      }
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
    return { status: result.status, noBaselineTests };
  } finally {
    // A killed Docker client must not leave a candidate running after timeout.
    command('docker', ['rm', '--force', name], { timeout: budget.cleanup_seconds * 1_000 });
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
      sdk: [...inspected.modules].some((module) => verificationTasks(module).requiresSdk) ? inspected.profile.sdk : null,
    }, sdk);
    temporary = mkdtempSync(join(tmpdir(), 'koin-independent-'));
    const control = join(temporary, 'control');
    mkdirSync(control);
    writeFileSync(join(control, 'init.gradle'), initScript);
    const baseDir = join(temporary, 'base');
    const headDir = join(temporary, 'head');
    snapshot(repository, inspected.base, baseDir, inspected.modules);
    snapshot(repository, inspected.head, headDir, inspected.modules);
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
    const regressions = new Map();
    for (const { path, className } of inspected.tests) {
      const module = verificationModule(path);
      if (!regressions.has(module)) regressions.set(module, []);
      regressions.get(module).push(className);
    }
    const runPair = (prefix, task, selectors) => [baseDir, headDir].map((source, index) => {
      const output = join(temporary, `${prefix}-${index}`);
      mkdirSync(output);
      chmodSync(output, 0o777);
      const result = docker(image, source, cache, output, control, [task], { sdk, selectors, test: true });
      const evidence = junitResults(output, selectors.length ? new Set(selectors) : null);
      return { ...result, evidence };
    });
    let groupIndex = 0;
    for (const [module, classes] of regressions) {
      const [base, fixed] = runPair(`regression-${groupIndex++}`, verificationTasks(module).test, classes);
      if (base.status === 0 || classes.some((name) => !base.evidence.get(name).failures)) {
        proof.state = 'failed';
        proof.reason = 'Regression does not fail by assertion on base';
        return proof;
      }
      if (fixed.status !== 0 || classes.some((name) => {
        const before = base.evidence.get(name);
        const after = fixed.evidence.get(name);
        return after.failures || JSON.stringify(before.cases) !== JSON.stringify(after.cases);
      })) {
        proof.state = 'failed';
        proof.reason = 'Fixed regression failed or changed executed assertions';
        return proof;
      }
      proof.passedChecks.push(...classes.map((name) => `base-fail-fixed-pass:${module}:${name}`));
    }
    // Remove the temporary base copies and the candidate tests before running the original suites.
    for (const { path } of inspected.tests) {
      rmSync(join(baseDir, path), { force: true });
      rmSync(join(headDir, path));
    }
    groupIndex = 0;
    for (const module of inspected.modules) {
      const [base, fixed] = runPair(`preserved-${groupIndex++}`, verificationTasks(module).test, []);
      if (base.status !== 0 || [...base.evidence.values()].some(({ failures }) => failures))
        throw new Error('Existing baseline checks could not complete offline');
      if (!base.evidence.size && base.noBaselineTests && !fixed.evidence.size && fixed.noBaselineTests && fixed.status === 0) {
        proof.unverifiedChecks.push(NO_BASELINE + module);
        continue;
      }
      if (!base.evidence.size || base.noBaselineTests || fixed.noBaselineTests)
        throw new Error(`Baseline test availability could not be verified: ${module}`);
      if ([...fixed.evidence.values()].some(({ failures }) => failures)) {
        proof.state = 'failed';
        proof.reason = 'Fix breaks existing behavior';
        return proof;
      }
      if (fixed.status !== 0 || base.evidence.size !== fixed.evidence.size ||
          [...base.evidence].some(([name, { cases }]) =>
            JSON.stringify(cases) !== JSON.stringify(fixed.evidence.get(name)?.cases)))
        throw new Error('Existing behavior check execution changed or failed setup');
      for (const name of base.evidence.keys()) proof.passedChecks.push(`preserved-behavior:${module}:${name}`);
    }
    for (const { path } of inspected.tests)
      writeFileSync(join(headDir, path), blob(repository, inspected.head.get(path)), { mode: 0o444 });
    const buildTasks = [...inspected.modules].flatMap((module) => verificationTasks(module).build);
    const buildOutput = join(temporary, 'build');
    mkdirSync(buildOutput);
    chmodSync(buildOutput, 0o777);
    if (docker(image, headDir, cache, buildOutput, control, buildTasks, { sdk }).status !== 0)
      throw new Error('Offline relevant static build unavailable or failed');
    proof.passedChecks.push('relevant-static-build');
    proof.unverifiedChecks = [...new Set(proof.unverifiedChecks)];
    return validateExternalProof(input, { ...proof, state: 'passed' });
  } catch (error) {
    proof.reason = error.message;
    return proof;
  } finally {
    if (temporary) rmSync(temporary, { recursive: true, force: true });
  }
}

export function prepareExternalVerification(input, options = {}) {
  const { profile, modules } = validateExternalInput(input);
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
    sdk: [...modules].some((module) => verificationTasks(module).requiresSdk) ? profile.sdk : null,
  }, sdk);
  const temporary = mkdtempSync(join(tmpdir(), 'koin-prepare-'));
  try {
    const source = join(temporary, 'base');
    snapshot(repository, inspected.base, source, modules);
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
    const tasks = [...modules].flatMap((module) => [
      ...verificationTasks(module).prepare, `:${module.replaceAll('/', ':')}:koinPrepareTestRuntime`,
    ]);
    if (docker(image, source, cache, output, control, tasks, { prepare: true, sdk }).status !== 0)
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
