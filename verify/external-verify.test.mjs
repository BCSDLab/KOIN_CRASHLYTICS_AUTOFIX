import assert from 'node:assert/strict';
import test from 'node:test';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdtempSync, mkdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  assembleCandidate,
  inspectExternalSource,
  junitResults,
  prepareExternalVerification,
  runExternalVerification,
} from './external-verify.mjs';
import { manifestDigest, validateExternalInput, validateExternalProof } from './external-profiles.mjs';

const digest = (text) => createHash('sha256').update(text).digest('hex');
const sourcePath = 'domain/src/main/java/in/koreatech/koin/Divide.java';
const testPath = 'domain/src/test/java/in/koreatech/koin/RegressionTest.java';
const preservedPath = 'domain/src/test/java/in/koreatech/koin/PreservedTest.java';
const regression =
  'package in.koreatech.koin; import org.junit.jupiter.api.Test; public class RegressionTest { @Test public void run() { if (Divide.half(0) != 0) throw new AssertionError(); } }';
const preserved =
  'package in.koreatech.koin; import org.junit.jupiter.api.Test; public class PreservedTest { @Test public void run() { if (Divide.half(4) != 2) throw new AssertionError(); } }';
const wrapper = '#!/bin/sh\nset -eu\nexec gradle "$@"\n';
const fixtureBuild = `plugins { id 'java' }
repositories { mavenCentral() }
dependencies {
  testImplementation 'org.junit.jupiter:junit-jupiter:5.11.4'
  testRuntimeOnly 'org.junit.platform:junit-platform-launcher:1.11.4'
}
tasks.named('test') { useJUnitPlatform() }
`;
function fixture(
  t,
  {
    change,
    mode = '100644',
    testSource = regression,
    baselineTestSource = preserved,
    baselineFiles = [],
    links = [],
    build = fixtureBuild,
  } = {},
) {
  const directory = mkdtempSync(join(tmpdir(), 'external-verifier-test-'));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const env = {
    PATH: process.env.PATH,
    HOME: directory,
    GIT_AUTHOR_NAME: 'Fixture',
    GIT_AUTHOR_EMAIL: 'fixture@example.invalid',
    GIT_COMMITTER_NAME: 'Fixture',
    GIT_COMMITTER_EMAIL: 'fixture@example.invalid',
    GIT_CONFIG_NOSYSTEM: '1',
  };
  const git = (args, input) => {
    const result = spawnSync('git', ['-C', directory, ...args], { input, env, encoding: 'utf8' });
    assert.equal(result.status, 0, result.stderr);
    return result.stdout.trim();
  };
  const repository = 'BCSDLab/KOIN_ANDROID';
  const sourceFile = sourcePath,
    testFile = testPath,
    preservedFile = preservedPath;
  git(['init', '-q']);
  git(['remote', 'add', 'origin', `https://github.com/${repository}.git`]);
  const files = new Map([
    [
      sourceFile,
      'package in.koreatech.koin; public class Divide { public static int half(int n) { return n == 0 ? 1 : n / 2; } }',
    ],
    ...(baselineTestSource === null ? [] : [[preservedFile, baselineTestSource]]),
    ['gradlew', wrapper],
    ['build.gradle', build],
    ['settings.gradle', "rootProject.name = 'isolated-fixture'\ninclude('domain')\n"],
    ...baselineFiles,
    ...links,
  ]);
  files.set('domain/build.gradle', fixtureBuild);
  const originalFiles = new Map(files);
  function commit(parent) {
    git(['read-tree', '--empty']);
    for (const [path, value] of files) {
      const oid = git(['hash-object', '-w', '--stdin'], value);
      const fileMode = path === testFile ? mode : links.some(([name]) => name === path) ? '120000' : '100644';
      git(['update-index', '--add', '--cacheinfo', fileMode, oid, path]);
    }
    const tree = git(['write-tree']);
    return git(['commit-tree', tree, ...(parent ? ['-p', parent] : [])], 'fixture\n');
  }
  const baseSha = commit();
  git(['update-ref', 'HEAD', baseSha]);
  files.set(sourceFile, files.get(sourceFile).replace('n == 0 ? 1 : n / 2', 'n / 2'));
  files.set(testFile, testSource);
  if (change) change(files);
  const headSha = commit(baseSha);
  const changed = [...files].filter(([path, value]) => originalFiles.get(path) !== value);
  const request = {
    source: 'crashlytics',
    repository,
    baseSha,
    manifest: changed.map(([path, value]) => ({ path, sha256: digest(value) })),
    regression_tests: [{ path: testFile, className: 'in.koreatech.koin.RegressionTest' }],
  };
  return {
    directory,
    files: changed.map(([path, content]) => ({ path, content })),
    git,
    request,
    input: { ...request, headSha },
  };
}

test('assembles a deterministic child of the checked-out base without changing the index or worktree', (t) => {
  const {
    directory,
    files,
    git,
    request,
    input: { headSha: priorHead },
  } = fixture(t);
  const index = git(['write-tree']);
  const candidate = assembleCandidate({ files, request }, directory);
  assert.notEqual(candidate.headSha, priorHead);
  assert.equal(candidate.headSha, assembleCandidate({ files: [...files].reverse(), request }, directory).headSha);
  assert.equal(git(['rev-parse', `${candidate.headSha}^`]), request.baseSha);
  assert.equal(git(['rev-parse', `${candidate.headSha}^{tree}`]), git(['rev-parse', `${priorHead}^{tree}`]));
  assert.equal(git(['rev-parse', 'HEAD']), request.baseSha);
  assert.equal(git(['write-tree']), index);
  assert.throws(() => readFileSync(join(directory, sourcePath)), { code: 'ENOENT' });
  git(['update-ref', 'HEAD', priorHead]);
  assert.throws(() => assembleCandidate({ files, request }, directory), /Checkout does not match/);
});

test('rejects changed bytes and forbidden paths before assembling a candidate', (t) => {
  const { directory, files, request } = fixture(t);
  const changed = [{ ...files[0], content: `${files[0].content}\n` }, ...files.slice(1)];
  assert.throws(() => assembleCandidate({ files: changed, request }, directory), /bytes do not match/);
  assert.throws(() => assembleCandidate({ files: [files[0], files[0]], request }, directory), /bytes do not match/);
  const manifest = [
    { ...request.manifest[0], path: 'domain/src/main/java/../build.gradle' },
    ...request.manifest.slice(1),
  ];
  assert.throws(
    () => assembleCandidate({ files, request: { ...request, manifest } }, directory),
    /Forbidden manifest entry/,
  );
});

test('binds proof to source objects and exact manifest', (t) => {
  const { directory, input } = fixture(t);
  assert.equal(inspectExternalSource(input, directory).manifestSha256, manifestDigest(input.manifest));
  assert.throws(
    () =>
      inspectExternalSource(
        { ...input, manifest: input.manifest.map((entry) => ({ ...entry, sha256: '0'.repeat(64) })) },
        directory,
      ),
    /mismatch/,
  );
  assert.throws(() => inspectExternalSource({ ...input, manifest: input.manifest.slice(1) }, directory), /manifest/);
});

test('protects configuration and baseline tests', (t) => {
  for (const path of ['build.gradle', preservedPath]) {
    const { directory, input } = fixture(t, { change: (files) => files.set(path, 'mutated') });
    if (path === preservedPath)
      input.regression_tests.push({
        path,
        className: 'in.koreatech.koin.PreservedTest',
      });
    assert.throws(() => inspectExternalSource(input, directory), /Forbidden|protected/);
  }
});

test('documentation links are retained for manifest comparison but remain outside the patch', (t) => {
  const links = [['AGENTS.md', 'CLAUDE.md'], ['.codex/skills/commit', '../../.agents/skills/commit']];
  const { directory, request, files } = fixture(t, { links });
  const input = assembleCandidate({ request, files }, directory);
  assert.equal(inspectExternalSource(input, directory).base.get('AGENTS.md').mode, '120000');
  const modified = fixture(t, { links, change: (entries) => entries.set('AGENTS.md', 'GEMINI.md') });
  modified.input.manifest = modified.input.manifest.filter(({ path }) => path !== 'AGENTS.md');
  assert.throws(() => inspectExternalSource(modified.input, modified.directory), /manifest does not match/);
  const unsafe = fixture(t, { links: [['domain/build.gradle.kts', '../other.gradle.kts']] });
  assert.throws(() => inspectExternalSource(unsafe.input, unsafe.directory), /Symlink/);
});

test('rejects symlink snapshots and snapshot assertions', (t) => {
  const linked = fixture(t, { mode: '120000' });
  assert.throws(() => inspectExternalSource(linked.input, linked.directory), /Symlink/);
  const snapshot = fixture(t, { testSource: regression.replace('Divide.half(0)', 'snapshot(0)') });
  assert.throws(() => inspectExternalSource(snapshot.input, snapshot.directory), /Snapshot/);
});

test('missing approved image is unverified and not a pass', (t) => {
  const { directory, input } = fixture(t);
  const result = runExternalVerification(input, { repository: directory, image: '' });
  assert.equal(result.state, 'unverified');
  assert.deepEqual(result.passedChecks, []);
  assert.ok(result.unverifiedChecks.includes('original-apk-avd-replay'));
  assert.ok(result.unverifiedChecks.includes('full-android-build'));
});

test('rejects setup errors, skipped tests, absent assertions and report symlinks', (t) => {
  const directory = mkdtempSync(join(tmpdir(), 'junit-evidence-'));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const file = join(directory, 'TEST.xml');
  for (const body of ['<error/>', '<skipped/>', '<failure type="java.lang.IllegalStateException"/>']) {
    writeFileSync(file, `<testsuite><testcase classname="a.Test" name="run">${body}</testcase></testsuite>`);
    assert.throws(() => junitResults(directory, new Set(['a.Test'])));
  }
  writeFileSync(file, '<testsuite/>');
  assert.throws(() => junitResults(directory, new Set(['a.Test'])), /No executed/);
  rmSync(file);
  symlinkSync('/etc/passwd', file);
  assert.throws(() => junitResults(directory), /Symlink/);
});

test('rejects forbidden draft paths at independent handoff', (t) => {
  const { request } = fixture(t);
  for (const path of ['business/src/main/java/example/Counter.kt', 'domain/src/test/java/example/CounterRegression.kt',
    'domain/src/test/java/Secrets/CounterTest.kt', 'domain/src/test/java/example/CounterTest.kt\n']) {
    const manifest = request.manifest.map((entry, index) => index ? { ...entry, path } : entry);
    assert.throws(() => validateExternalInput({ ...request, manifest }, { unassembled: true }), /Forbidden/);
  }
});

test('assigns a feature named src to its actual module', (t) => {
  const { request } = fixture(t);
  const move = (path) => path.replace(/^domain\//, 'feature/src/');
  request.manifest.forEach((entry) => { entry.path = move(entry.path); });
  request.regression_tests[0].path = move(request.regression_tests[0].path);
  assert.deepEqual([...validateExternalInput(request, { unassembled: true }).modules], ['feature/src']);
});

test('rejects supplied commands and invalid source binding', (t) => {
  const { input } = fixture(t);
  assert.throws(() => validateExternalInput({ ...input, command: 'echo passed' }), /configuration/);
  assert.throws(() => validateExternalInput({ repository: 'attacker/repo' }), /binding/);
});

test('rejects proof identity mismatch, missing checks and claimed excluded coverage', (t) => {
  const { input } = fixture(t);
  const proof = {
    state: 'passed',
    baseSha: input.baseSha,
    headSha: input.headSha,
    manifestSha256: manifestDigest(input.manifest),
    passedChecks: [
      'base-fail-fixed-pass:domain:in.koreatech.koin.RegressionTest',
      'preserved-behavior:domain:in.koreatech.koin.PreservedTest',
      'relevant-static-build',
    ],
    unverifiedChecks: ['original-apk-avd-replay', 'full-android-build'],
  };
  assert.equal(validateExternalProof(input, proof), proof);
  for (const key of ['baseSha', 'headSha', 'manifestSha256'])
    assert.throws(() => validateExternalProof(input, { ...proof, [key]: '0'.repeat(proof[key].length) }), /mismatch/);
  assert.throws(() => validateExternalProof(input, { ...proof, passedChecks: ['relevant-static-build'] }), /Missing/);
  const noBaseline = {
    ...proof,
    passedChecks: proof.passedChecks.filter((check) => !check.startsWith('preserved-behavior:')),
    unverifiedChecks: [...proof.unverifiedChecks, 'no-existing-behavior-tests:domain'],
  };
  assert.equal(validateExternalProof(input, noBaseline), noBaseline);
  assert.throws(() => validateExternalProof(input, { ...noBaseline, unverifiedChecks: proof.unverifiedChecks }), /Missing/);
  assert.throws(() => validateExternalProof(input, { ...proof, unverifiedChecks: [] }), /unverified/);
});

test(
  'real Android domain base assertion fails, fixed assertion passes, existing behavior remains',
  { skip: !process.env.KOIN_VERIFY_FIXTURE_IMAGE },
  (t) => {
    const { directory, files, request } = fixture(t, {
      baselineTestSource: null,
      baselineFiles: [
        ['domain/src/testDebug/java/in/koreatech/koin/ArithmeticCases.java',
          preserved.replace('public class PreservedTest', 'class PreservedTest')],
        ['domain/src/testDebug/java/DefaultCases.java',
          'import org.junit.jupiter.api.Test; class UnqualifiedBaseline { @Test void runs() {} }'],
        ['gradle.properties', 'org.gradle.configuration-cache=true\norg.gradle.caching=true\n'],
        ['gradlew', `#!/bin/sh
set -eu
gradle "$@"
# Seed a cached baseline report before the isolated verification runs.
if [ "\${KOIN_VERIFY_PREPARE:-}" = 1 ]; then
  gradle --no-daemon --no-configuration-cache --project-cache-dir /work/project-cache \\
    --init-script /control/init.gradle :domain:test
fi
`],
      ],
      links: [['AGENTS.md', 'CLAUDE.md'], ['.claude/skills/commit', '../../.agents/skills/commit']],
      build: `${fixtureBuild}
project(':domain') {
  plugins.withId('java') {
    sourceSets.test.java.srcDir('src/testDebug/java')
    afterEvaluate {
      tasks.named('test') {
        reports.junitXml.outputLocation.set(layout.buildDirectory.dir('android-style/test-results'))
        doFirst { testTask ->
          if (rootProject.file('AGENTS.md').exists() || java.nio.file.Files.isSymbolicLink(rootProject.file('AGENTS.md').toPath())) {
            throw new GradleException('Documentation link reached executable snapshot')
          }
          def hasCandidateTest = testTask.project.file('src/test/java/in/koreatech/koin/RegressionTest.java').exists()
          if (hasCandidateTest != !testTask.filter.commandLineIncludePatterns.empty) {
            throw new GradleException('Candidate test visibility does not match verification phase')
          }
        }
      }
    }
  }
}
`,
    });
    const input = assembleCandidate({ files, request }, directory);
    const cache = join(directory, 'cache');
    mkdirSync(cache);
    const options = { repository: directory, image: process.env.KOIN_VERIFY_FIXTURE_IMAGE, cache };
    prepareExternalVerification(input, options);
    const result = runExternalVerification(input, options);
    assert.equal(result.state, 'passed', JSON.stringify(result));
    assert.ok(result.passedChecks.includes('base-fail-fixed-pass:domain:in.koreatech.koin.RegressionTest'));
    assert.ok(result.passedChecks.includes('preserved-behavior:domain:in.koreatech.koin.PreservedTest'), JSON.stringify(result));
    assert.ok(result.passedChecks.includes('preserved-behavior:domain:UnqualifiedBaseline'));
    const marker = join(cache, 'koin-verifier-cache.json');
    const proof = JSON.parse(readFileSync(marker));
    proof.baseSha = '0'.repeat(40);
    writeFileSync(marker, JSON.stringify(proof));
    assert.match(runExternalVerification(input, options).reason, /proof mismatch/);
  },
);

for (const helpers of [false, true]) test(
  `real Gradle accepts no baseline ${helpers ? 'with a compiled helper' : 'without test sources'} and checks grouped regressions`,
  { skip: !process.env.KOIN_VERIFY_FIXTURE_IMAGE },
  (t) => {
    const secondPath = 'domain/src/test/java/in/koreatech/koin/SecondTest.java';
    const { directory, files, request } = fixture(t, {
      baselineTestSource: null,
      baselineFiles: helpers ? [['domain/src/test/java/in/koreatech/koin/TestSupport.java',
        'package in.koreatech.koin; final class TestSupport {}']] : [],
      change: (entries) => entries.set(secondPath, regression.replace('RegressionTest', 'SecondTest')),
    });
    request.regression_tests.push({ path: secondPath, className: 'in.koreatech.koin.SecondTest' });
    const input = assembleCandidate({ files, request }, directory);
    const cache = join(directory, 'cache');
    mkdirSync(cache);
    const options = { repository: directory, image: process.env.KOIN_VERIFY_FIXTURE_IMAGE, cache };
    prepareExternalVerification(input, options);
    const proof = runExternalVerification(input, options);
    assert.equal(proof.state, 'passed', JSON.stringify(proof));
    assert.deepEqual(proof.passedChecks, [
      'base-fail-fixed-pass:domain:in.koreatech.koin.RegressionTest',
      'base-fail-fixed-pass:domain:in.koreatech.koin.SecondTest',
      'relevant-static-build',
    ]);
    assert.ok(proof.unverifiedChecks.includes('no-existing-behavior-tests:domain'));
  },
);

for (const [mode, taskConfig] of [
  ['skipped', 'onlyIf { !filter.commandLineIncludePatterns.empty }'],
  ['predicate-filtered', "exclude { it.name == 'PreservedTest.class' }"],
]) test(
  `real Gradle does not mistake a ${mode} baseline for an empty baseline`,
  { skip: !process.env.KOIN_VERIFY_FIXTURE_IMAGE },
  (t) => {
    const { directory, input } = fixture(t, {
      baselineFiles: [['domain/src/test/java/in/koreatech/koin/TestSupport.java',
        'package in.koreatech.koin; final class TestSupport {}']],
      build: `${fixtureBuild}\nproject(':domain') {
        plugins.withId('java') {
          tasks.named('test') { ${taskConfig} }
        }
      }\n`,
    });
    const cache = join(directory, 'cache');
    mkdirSync(cache);
    const options = { repository: directory, image: process.env.KOIN_VERIFY_FIXTURE_IMAGE, cache };
    prepareExternalVerification(input, options);
    const proof = runExternalVerification(input, options);
    assert.equal(proof.state, 'unverified', JSON.stringify(proof));
    assert.match(proof.reason, /Baseline test availability could not be verified: domain/);
    assert.ok(proof.passedChecks.includes('base-fail-fixed-pass:domain:in.koreatech.koin.RegressionTest'));
    assert.ok(!proof.unverifiedChecks.includes('no-existing-behavior-tests:domain'));
  },
);

test(
  'real Android domain fixtures reject nonregressions, setup failures and broken preserved behavior',
  { skip: !process.env.KOIN_VERIFY_FIXTURE_IMAGE },
  (t) => {
    const cases = [
      {
        testSource: regression.replace('Divide.half(0) != 0', 'Divide.half(2) != 1'),
        state: 'failed',
        reason: /does not fail/,
      },
      {
        testSource: regression.replace('throw new AssertionError()', 'throw new IllegalStateException()'),
        state: 'unverified',
        reason: /not a regression assertion/,
      },
      {
        change: (files) =>
          files.set(
            sourcePath,
            'package in.koreatech.koin; public class Divide { public static int half(int n) { return 0; } }',
          ),
        state: 'failed',
        reason: /breaks existing behavior/,
      },
    ];
    for (const scenario of cases) {
      const { directory, input } = fixture(t, scenario);
      const cache = join(directory, 'cache');
      mkdirSync(cache);
      const options = { repository: directory, image: process.env.KOIN_VERIFY_FIXTURE_IMAGE, cache };
      prepareExternalVerification(input, options);
      const result = runExternalVerification(input, options);
      assert.equal(result.state, scenario.state, JSON.stringify(result));
      assert.match(result.reason, scenario.reason);
    }
  },
);

test('credential templates remain in immutable proof while actual environment secrets reject', (t) => {
  const example = fixture(t, { baselineFiles: [['.env.example', 'EXAMPLE_USER=placeholder\n']] });
  const inspected = inspectExternalSource(example.input, example.directory);
  assert.ok(inspected.base.has('.env.example'));
  assert.ok(inspected.head.has('.env.example'));
  const secret = fixture(t, { baselineFiles: [['.env', 'FIXTURE_ONLY_NOT_A_SECRET=value\n']] });
  assert.throws(() => inspectExternalSource(secret.input, secret.directory), /Credential-bearing/);
  const mutated = fixture(t, {
    baselineFiles: [['.env.example', 'EXAMPLE_USER=placeholder\n']],
    change: (files) => files.set('.env.example', 'altered\n'),
  });
  mutated.input.manifest = mutated.input.manifest.filter((entry) => entry.path !== '.env.example');
  assert.throws(() => inspectExternalSource(mutated.input, mutated.directory), /manifest does not match/);
});

test(
  'real Android domain build excludes the protected credential template from both snapshots',
  { skip: !process.env.KOIN_VERIFY_FIXTURE_IMAGE },
  (t) => {
    const { directory, input } = fixture(t, {
      baselineFiles: [['.env.example', 'EXAMPLE_USER=placeholder\n']],
      build: `${fixtureBuild}\nif (file('.env.example').exists()) throw new GradleException('Credential template reached executable snapshot')\n`,
    });
    const cache = join(directory, 'cache');
    mkdirSync(cache);
    const options = { repository: directory, image: process.env.KOIN_VERIFY_FIXTURE_IMAGE, cache };
    prepareExternalVerification(input, options);
    assert.equal(runExternalVerification(input, options).state, 'passed');
  },
);

test(
  'parameterized-only qualified baseline tests execute and detect a preserved behavior regression',
  { skip: !process.env.KOIN_VERIFY_FIXTURE_IMAGE },
  (t) => {
    const parameterized =
      'package in.koreatech.koin; public class PreservedTest { @org.junit.jupiter.params.ParameterizedTest @org.junit.jupiter.params.provider.ValueSource(ints={4,6}) public void run(int n) { org.junit.jupiter.api.Assertions.assertEquals(n / 2, Divide.half(n)); } }';
    for (const breaksPreservedBehavior of [false, true]) {
      const { directory, input } = fixture(t, {
        baselineTestSource: parameterized,
        ...(breaksPreservedBehavior
          ? {
              change: (files) =>
                files.set(
                  sourcePath,
                  'package in.koreatech.koin; public class Divide { public static int half(int n) { return 0; } }',
                ),
            }
          : {}),
      });
      const cache = join(directory, 'cache');
      mkdirSync(cache);
      const options = { repository: directory, image: process.env.KOIN_VERIFY_FIXTURE_IMAGE, cache };
      prepareExternalVerification(input, options);
      const result = runExternalVerification(input, options);
      assert.equal(result.state, breaksPreservedBehavior ? 'failed' : 'passed', JSON.stringify(result));
      if (breaksPreservedBehavior) assert.match(result.reason, /breaks existing behavior/);
      else assert.ok(result.passedChecks.includes('preserved-behavior:domain:in.koreatech.koin.PreservedTest'));
    }
  },
);

test('nested unit and instrumentation tests cannot masquerade as modified production sources', (t) => {
  for (const kind of ['test', 'androidTest']) {
    const path = `domain/src/main/java/in/koreatech/koin/src/${kind}/NestedTest.java`;
    const { directory, input } = fixture(t, {
      baselineFiles: [[path, 'package in.koreatech.koin; public class NestedTest {}']],
      change: (files) =>
        files.set(path, 'package in.koreatech.koin; public class NestedTest { public boolean disabled = true; }'),
    });
    assert.throws(() => inspectExternalSource(input, directory), /Protected test path/);
  }
});
