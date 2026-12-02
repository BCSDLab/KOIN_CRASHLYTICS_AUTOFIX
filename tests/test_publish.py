import hashlib
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit

import pytest

from crashfix.publish import PublicationError, publish, resume_publication

PARENT = '1' * 40
HEAD = '2' * 40
SOURCE = 'app/src/main/java/example/Counter.kt'
TEST = 'app/src/test/java/example/CounterTest.kt'
RUN = 'https://github.com/example/app/actions/runs/123'
CRASH = 'https://console.firebase.google.com/project/kap-chat/crashlytics/app/android:in.koreatech.koin/issues/issue'


def proposal():
    return {'title': 'Fix counter callback', 'cause': 'Disposed state receives callbacks.', 'solution': 'Stop disposed callbacks.', 'uncertainties': ['Original event timing is unconfirmed.'], 'preserved_behaviors': ['Live callback timing remains unchanged.'], 'regression_tests': [{'path': TEST, 'behavior': 'Disposed consumer receives no new state.'}], 'files': [{'path': SOURCE, 'content': 'class Counter { fun dispose() {} }\n'}, {'path': TEST, 'content': 'class CounterTest { @Test fun disposedConsumer() {} }\n'}]}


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
        self.tree = [{'path': SOURCE, 'type': 'blob', 'mode': '100644', 'sha': 'old-source'}]

    def rest(self, method, path, body=None):
        self.calls.append((method, path, body))
        base = '/repos/example/app'
        assert path.startswith(base + '/')
        route = path[len(base):]
        if method == 'GET' and route.startswith('/git/ref/heads/'):
            if not self.ref:
                raise NotFound()
            return {'object': {'sha': self.ref}}
        if method == 'GET' and route == '/commits/' + HEAD:
            return self.commit
        if method == 'GET' and route == '/git/commits/' + PARENT:
            return {'tree': {'sha': 'parent-tree'}}
        if method == 'GET' and route == '/git/trees/parent-tree?recursive=1':
            return {'tree': self.tree, 'truncated': False}
        if method == 'POST' and route == '/git/trees':
            assert body['base_tree'] == 'parent-tree'
            assert {x['path'] for x in body['tree']} == {SOURCE, TEST}
            return {'sha': 'new-tree'}
        if method == 'POST' and route == '/git/commits':
            assert body['parents'] == [PARENT]
            self.commit = {'author': {'login': self.bot_login}, 'committer': {'login': self.bot_login}, 'parents': [{'sha': PARENT}], 'commit': {'message': body['message']}}
            return {'sha': HEAD}
        if method == 'POST' and route == '/git/refs':
            assert self.ref is None
            assert body['sha'] == HEAD
            self.ref = HEAD
            return {'object': {'sha': HEAD}}
        if method == 'GET' and route.startswith('/pulls?'):
            target = parse_qs(urlsplit(route).query)['base'][0]
            return [self.prs[target]] if target in self.prs else []
        if method == 'POST' and route == '/pulls':
            target = body['base']
            if target == 'develop' and self.fail_develop_once:
                self.fail_develop_once = False
                raise RuntimeError('temporary publication interruption')
            assert target not in self.prs
            assert body['draft'] is False
            assert not body.get('auto_merge')
            pr = {'number': len(self.prs) + 1, 'html_url': 'https://github.com/example/app/pull/' + str(len(self.prs) + 1), 'head': {'ref': body['head'], 'sha': HEAD, 'repo': {'full_name': self.repository}}, 'base': {'ref': target}, 'user': {'login': self.bot_login}, 'state': 'open'}
            self.prs[target] = pr
            return pr
        raise AssertionError(f'Unexpected GitHub request: {method} {route}')


@pytest.fixture
def alert():
    return SimpleNamespace(identity='a' * 64, app_id='1:123:android:abc', issue_id='issue')


def test_publishes_same_production_parent_head_without_ci_or_merge(alert):
    github = GitHub()
    result = publish(github, alert, proposal(), PARENT, RUN, crashlytics_url=CRASH)
    assert result['head_sha'] == HEAD
    assert result['branch'] == 'fix/crashlytics-' + 'a' * 16
    assert set(result['pull_requests']) == {'production', 'develop'}
    posts = [body for method, path, body in github.calls if method == 'POST' and path.endswith('/pulls')]
    assert {p['base'] for p in posts} == {'production', 'develop'}
    assert len({p['head'] for p in posts}) == 1
    assert all('아직 관찰하지 않았습니다' in p['body'] and TEST in p['body'] and RUN in p['body'] for p in posts)
    assert not any(any(word in path for word in ('/merge', '/check-runs', '/status', '/actions', '/comments', '/issues')) for _, path, _ in github.calls)
    assert not any(method in ('PATCH', 'PUT', 'DELETE') for method, _, _ in github.calls)


def test_partial_publication_resumes_without_model_or_new_commit(alert):
    github = GitHub()
    github.fail_develop_once = True
    with pytest.raises(RuntimeError, match='interruption'):
        publish(github, alert, proposal(), PARENT, RUN, crashlytics_url=CRASH)
    assert set(github.prs) == {'production'}
    first_count = len(github.calls)
    result = resume_publication(github, alert, RUN)
    assert set(result['pull_requests']) == {'production', 'develop'}
    writes = [(path, body) for method, path, body in github.calls[first_count:] if method != 'GET']
    assert len(writes) == 1
    assert writes[0][0].endswith('/pulls') and writes[0][1]['base'] == 'develop'
    before = len(github.calls)
    assert resume_publication(github, alert, RUN) == result
    assert all(method == 'GET' for method, _, _ in github.calls[before:])


def test_closed_or_failing_ci_pr_is_never_modified(alert):
    github = GitHub()
    publish(github, alert, proposal(), PARENT, RUN, crashlytics_url=CRASH)
    github.prs['production']['state'] = 'closed'
    github.prs['production']['mergeable_state'] = 'blocked'
    before = len(github.calls)
    resume_publication(github, alert, RUN)
    assert all(method == 'GET' for method, _, _ in github.calls[before:])


def test_foreign_branch_is_not_overwritten(alert):
    github = GitHub()
    publish(github, alert, proposal(), PARENT, RUN, crashlytics_url=CRASH)
    github.commit['author']['login'] = 'other'
    before = len(github.calls)
    with pytest.raises(PublicationError, match='bot-owned'):
        resume_publication(github, alert, RUN)
    assert all(method == 'GET' for method, _, _ in github.calls[before:])


def test_tampered_parent_metadata_rejected(alert):
    github = GitHub()
    publish(github, alert, proposal(), PARENT, RUN, crashlytics_url=CRASH)
    github.commit['parents'] = [{'sha': 'develop-parent'}]
    with pytest.raises(PublicationError, match='metadata'):
        resume_publication(github, alert, RUN)


def test_unsafe_target_rejected_before_writes(alert):
    github = GitHub()
    github.tree[0]['mode'] = '120000'
    with pytest.raises(PublicationError, match='Unsafe'):
        publish(github, alert, proposal(), PARENT, RUN, crashlytics_url=CRASH)
    assert all(method == 'GET' for method, _, _ in github.calls)


def test_public_prose_redacts_credentials_and_unapproved_mentions(alert):
    github = GitHub()
    value = proposal()
    value['cause'] = 'Contact victim@example.com @outsider @kongwoojin Bearer supersecret ghp_abcdef12345'
    publish(github, alert, value, PARENT, RUN, crashlytics_url=CRASH)
    message = github.commit['commit']['message']
    assert 'victim@example.com' not in message
    assert '@outsider' not in message
    assert '@kongwoojin' in message
    assert 'supersecret' not in message
    assert 'ghp_abcdef12345' not in message


def test_missing_branch_returns_none_without_writes(alert):
    github = GitHub()
    assert resume_publication(github, alert, RUN) is None
    assert all(method == 'GET' for method, _, _ in github.calls)


def test_branch_only_interruption_recovers_from_commit_message(alert):
    github = GitHub()
    original = github.rest
    def interrupt_first_pr(method, path, body=None):
        if method == 'POST' and path.endswith('/pulls'):
            raise RuntimeError('interrupted before first PR')
        return original(method, path, body)
    github.rest = interrupt_first_pr
    with pytest.raises(RuntimeError, match='first PR'):
        publish(github, alert, proposal(), PARENT, RUN, crashlytics_url=CRASH)
    assert github.ref == HEAD
    assert not github.prs
    github.rest = original
    before = len(github.calls)
    result = resume_publication(github, alert, RUN)
    assert set(result['pull_requests']) == {'production', 'develop'}
    writes = [path for method, path, _ in github.calls[before:] if method != 'GET']
    assert writes == ['/repos/example/app/pulls', '/repos/example/app/pulls']


def test_unchanged_patch_rejected_before_git_writes(alert):
    github = GitHub()
    content = proposal()['files'][0]['content'].encode()
    github.tree[0]['sha'] = hashlib.sha1(b'blob ' + str(len(content)).encode() + b'\0' + content).hexdigest()
    with pytest.raises(PublicationError, match='unchanged'):
        publish(github, alert, proposal(), PARENT, RUN, crashlytics_url=CRASH)
    assert all(method == 'GET' for method, _, _ in github.calls)


def test_foreign_existing_pr_is_not_modified(alert):
    github = GitHub()
    publish(github, alert, proposal(), PARENT, RUN, crashlytics_url=CRASH)
    github.prs['production']['user']['login'] = 'foreign'
    before = len(github.calls)
    with pytest.raises(PublicationError, match='recorded bot'):
        resume_publication(github, alert, RUN)
    assert all(method == 'GET' for method, _, _ in github.calls[before:])


def test_authoritative_crashlytics_link_is_published_and_recovered(alert):
    github = GitHub()
    publish(github, alert, proposal(), PARENT, RUN, crashlytics_url=CRASH)
    assert CRASH in github.commit['commit']['message']
    assert resume_publication(github, alert, RUN)['head_sha'] == HEAD


def test_invalid_crashlytics_link_fails_before_git_writes(alert):
    github = GitHub()
    with pytest.raises(PublicationError, match='Crashlytics'):
        publish(github, alert, proposal(), PARENT, RUN, crashlytics_url='https://other.invalid/private')
    assert all(method == 'GET' for method, _, _ in github.calls)
