import hashlib
from copy import deepcopy
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit

import pytest

from crashfix.verification import manifest_digest
from crashfix.publish import PublicationError, publish

PARENT = '1' * 40
HEAD = '2' * 40
SOURCE = 'koin/src/main/java/example/Counter.kt'
TEST = 'koin/src/test/java/example/CounterTest.kt'
RUN = 'https://github.com/example/app/actions/runs/123'
CRASH = 'https://console.firebase.google.com/project/kap-chat/crashlytics/app/android:in.koreatech.koin/issues/issue'


def proposal():
    return {'title': 'Fix counter callback', 'cause': 'Counter.dispose leaves a registered consumer.',
            'solution': 'Stop disposed callbacks.', 'uncertainties': ['Original timing is unconfirmed.'],
            'preserved_behaviors': ['Live callback timing remains unchanged.'],
            'regression_tests': [{'path': TEST, 'behavior': 'Disposed consumer receives no new state.'}],
            'files': [{'path': SOURCE, 'content': 'class Counter { fun dispose() {} }\n'},
                      {'path': TEST, 'content': 'package example\nclass CounterTest { @Test fun disposedConsumer() {} }\n'}]}


class NotFound(RuntimeError):
    status = 404


class GitHub:
    repository = 'example/app'
    bot_login = 'crashfix[bot]'

    def __init__(self):
        self.calls = []
        self.ref = None
        self.commit = None
        self.prs = {}
        self.fail_develop_once = False
        self.production = PARENT
        self.head_tree = None
        self.tree = [{'path': SOURCE, 'type': 'blob', 'mode': '100644', 'sha': 'old-source'}]

    def rest(self, method, path, body=None):
        self.calls.append((method, path, deepcopy(body)))
        root = '/repos/' + self.repository
        assert path.startswith(root + '/')
        route = path[len(root):]
        if method == 'GET' and route == '/git/ref/heads/production':
            return {'object': {'sha': self.production}}
        if method == 'GET' and route.startswith('/git/ref/heads/fix/'):
            if self.ref is None:
                raise NotFound()
            return {'object': {'sha': self.ref}}
        if method == 'GET' and route == '/commits/' + HEAD:
            return deepcopy(self.commit)
        if method == 'GET' and route == '/git/commits/' + PARENT:
            return {'tree': {'sha': 'parent-tree'}}
        if method == 'GET' and route == '/git/trees/parent-tree?recursive=1':
            return {'tree': deepcopy(self.tree), 'truncated': False}
        if method == 'GET' and route == '/git/trees/new-tree?recursive=1':
            return {'tree': deepcopy(self.head_tree), 'truncated': False}
        if method == 'POST' and route == '/git/trees':
            assert body['base_tree'] == 'parent-tree'
            entries = {entry['path']: entry for entry in self.tree}
            for item in body['tree']:
                data = item['content'].encode()
                sha = hashlib.sha1(f'blob {len(data)}\0'.encode() + data).hexdigest()
                entries[item['path']] = {k: item[k] for k in ('path', 'mode', 'type')} | {'sha': sha}
            self.head_tree = list(entries.values())
            return {'sha': 'new-tree'}
        if method == 'POST' and route == '/git/commits':
            self.commit = {'author': {'login': self.bot_login}, 'committer': {'login': 'web-flow'},
                           'parents': [{'sha': sha} for sha in body['parents']],
                           'commit': {'message': body['message'], 'tree': {'sha': body['tree']},
                                      'verification': {'verified': True, 'reason': 'valid'}}}
            return {'sha': HEAD}
        if method == 'POST' and route == '/git/refs':
            assert self.ref is None and body['ref'].startswith('refs/heads/fix/')
            self.ref = body['sha']
            return {'object': {'sha': self.ref}}
        if method == 'GET' and route.startswith('/pulls?'):
            assert parse_qs(urlsplit(route).query)['base'] == ['develop']
            return deepcopy(list(self.prs.values()))
        if method == 'POST' and route == '/pulls':
            if self.fail_develop_once:
                self.fail_develop_once = False
                raise RuntimeError('temporary publication interruption')
            assert not self.prs and body['base'] == 'develop' and body['draft'] is False
            pr = {'number': 1, 'html_url': f'https://github.com/{self.repository}/pull/1',
                  'draft': False, 'body': body['body'], 'user': {'login': self.bot_login},
                  'head': {'ref': body['head'], 'sha': self.ref, 'repo': {'full_name': self.repository}},
                  'base': {'ref': 'develop'}}
            self.prs['develop'] = pr
            return deepcopy(pr)
        raise AssertionError(f'Unexpected GitHub request: {method} {route}')


@pytest.fixture
def alert():
    return SimpleNamespace(identity='a' * 64, app_id='1:123:android:abc', issue_id='issue', app_version='5.2.5')


def publish_fixture(github, alert):
    value = proposal()
    manifest = [{'path': item['path'], 'sha256': hashlib.sha256(item['content'].encode()).hexdigest()}
                for item in value['files']]
    proof = {'state': 'passed', 'baseSha': PARENT, 'manifestSha256': manifest_digest(manifest),
             'passedChecks': ['base-fail-fixed-pass:koin:example.CounterTest', 'relevant-static-build'],
             'unverifiedChecks': ['full-android-build']}
    return publish(github, alert, value, PARENT, proof, RUN, crashlytics_url=CRASH)


def test_verified_pr_replay_does_not_modify_existing_pr(alert):
    github = GitHub()
    first = publish_fixture(github, alert)
    before = len(github.calls)
    assert publish_fixture(github, alert) == first
    assert all(method == 'GET' for method, _, _ in github.calls[before:])
    assert CRASH in github.prs['develop']['body'] and 'relevant-static-build' in github.prs['develop']['body']


@pytest.mark.parametrize('stale', ['production', 'existing test', 'foreign branch'])
def test_stale_verified_candidate_is_not_published(alert, stale):
    github = GitHub()
    if stale == 'production':
        github.production = '3' * 40
    elif stale == 'existing test':
        github.tree.append({'path': TEST, 'type': 'blob', 'mode': '100644', 'sha': 'existing-test'})
    else:
        publish_fixture(github, alert)
        github.head_tree.append({'path': 'unverified.kt', 'type': 'blob', 'mode': '100644', 'sha': 'tampered'})
    before = len(github.calls)
    with pytest.raises(PublicationError):
        publish_fixture(github, alert)
    assert all(method == 'GET' for method, _, _ in github.calls[before:])
