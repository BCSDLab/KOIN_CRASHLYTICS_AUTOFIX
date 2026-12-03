import base64
import hashlib
import json
import re
from copy import deepcopy
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit

import pytest

from crashfix.analysis import AnalysisError
from crashfix.publish import (
    ANALYSIS_END, ANALYSIS_START, CURRENT_MARKER, MARKER, PublicationError,
    issue_marker, publish, publish_issue, resume_publication, validate_issue,
)

PARENT = '1' * 40
HEAD = '2' * 40
SOURCE = 'app/src/main/java/example/Counter.kt'
TEST = 'app/src/test/java/example/CounterTest.kt'
RUN = 'https://github.com/example/app/actions/runs/123'
CRASH = 'https://console.firebase.google.com/project/kap-chat/crashlytics/app/android:in.koreatech.koin/issues/issue'


def proposal():
    return {'title': 'Fix counter callback', 'cause': 'Counter.dispose in app/src/main/java/example/Counter.kt leaves a registered consumer; Counter.subscribe callers deliver to disposed state.', 'solution': 'Stop disposed callbacks.', 'uncertainties': ['Original event timing is unconfirmed.'], 'preserved_behaviors': ['Live callback timing remains unchanged.'], 'regression_tests': [{'path': TEST, 'behavior': 'Disposed consumer receives no new state.'}], 'files': [{'path': SOURCE, 'content': 'class Counter { fun dispose() {} }\n'}, {'path': TEST, 'content': 'class CounterTest { @Test fun disposedConsumer() {} }\n'}]}


class NotFound(RuntimeError):
    status = 404


class GitHub:
    repository = 'example/app'
    bot_login = 'crashfix[bot]'

    def __init__(self):
        self.calls = []
        self.ref = None
        self.commit = None
        self.note_refs = {}
        self.note_commit = None
        self.note_tree = None
        self.note_content = None
        self.prs = {}
        self.issues = {}
        self.fail_develop_once = False
        self.tree = [{'path': SOURCE, 'type': 'blob', 'mode': '100644', 'sha': 'old-source'}]

    def _number(self):
        return max([0, *self.issues, *(pr['number'] for pr in self.prs.values())]) + 1

    def rest(self, method, path, body=None):
        self.calls.append((method, path, deepcopy(body)))
        base = '/repos/' + self.repository
        assert path.startswith(base + '/')
        route = path[len(base):]
        parsed = urlsplit(route)
        parts = parsed.path.strip('/').split('/')
        if method == 'GET' and route.startswith('/git/ref/heads/'):
            if not self.ref:
                raise NotFound()
            return {'object': {'sha': self.ref}}
        if method == 'GET' and route.startswith('/git/matching-refs/'):
            prefix = 'refs/' + route.removeprefix('/git/matching-refs/')
            return deepcopy([{'ref': name, 'object': {'sha': sha, 'type': 'commit'}}
                             for name, sha in self.note_refs.items() if name.startswith(prefix)])
        if method == 'GET' and route == '/commits/' + '3' * 40:
            return deepcopy(self.note_commit)
        if method == 'GET' and route == '/git/trees/notes-tree':
            return {'tree': deepcopy(self.note_tree), 'truncated': False}
        if method == 'GET' and route == '/git/blobs/' + '4' * 40:
            return {'encoding': 'base64', 'content': base64.b64encode(self.note_content.encode()).decode()}
        if method == 'GET' and route == '/commits/' + HEAD:
            return deepcopy(self.commit)
        if method == 'GET' and route == '/git/commits/' + PARENT:
            return {'tree': {'sha': 'parent-tree'}}
        if method == 'GET' and route == '/git/trees/parent-tree?recursive=1':
            return {'tree': deepcopy(self.tree), 'truncated': False}
        if method == 'POST' and route == '/git/trees':
            if 'base_tree' not in body:
                assert len(body['tree']) == 1
                entry = body['tree'][0]
                self.note_content = entry['content']
                self.note_tree = [{k: v for k, v in entry.items() if k != 'content'} | {'sha': '4' * 40}]
                return {'sha': 'notes-tree'}
            assert body['base_tree'] == 'parent-tree'
            assert {x['path'] for x in body['tree']} == {SOURCE, TEST}
            return {'sha': 'new-tree'}
        if method == 'POST' and route == '/git/commits':
            if body['tree'] == 'notes-tree':
                self.note_commit = {'author': {'login': self.bot_login}, 'committer': {'login': self.bot_login},
                                    'parents': [{'sha': sha} for sha in body['parents']],
                                    'commit': {'message': body['message'], 'tree': {'sha': 'notes-tree'}}}
                return {'sha': '3' * 40}
            assert body['parents'] == [PARENT]
            self.commit = {'author': {'login': self.bot_login}, 'committer': {'login': 'web-flow'},
                           'parents': [{'sha': PARENT}], 'commit': {'message': body['message'],
                           'verification': {'verified': True, 'reason': 'valid'}}}
            return {'sha': HEAD}
        if method == 'POST' and route == '/git/refs':
            if body['ref'].startswith('refs/notes/'):
                assert body['ref'] not in self.note_refs, 'Checkpoint refs are immutable'
                assert body['sha'] == '3' * 40
                self.note_refs[body['ref']] = body['sha']
                return {'object': {'sha': body['sha']}}
            assert self.ref is None
            assert body['sha'] == HEAD
            self.ref = HEAD
            return {'object': {'sha': HEAD}}
        if method == 'GET' and parsed.path == '/issues':
            query = parse_qs(parsed.query)
            assert query['state'] == ['all']
            page, size = int(query.get('page', ['1'])[0]), int(query.get('per_page', ['100'])[0])
            records = [*self.issues.values(), *(dict(pr, pull_request={'url': pr['html_url']}) for pr in self.prs.values())]
            if query.get('creator'):
                records = [record for record in records if record['user']['login'] == query['creator'][0]]
            records.sort(key=lambda item: item['number'], reverse=True)
            return deepcopy(records[(page - 1) * size:page * size])
        if method == 'POST' and route == '/issues':
            number = self._number()
            record = {'number': number, 'html_url': f'https://github.com/{self.repository}/issues/{number}', 'title': body['title'], 'body': body['body'], 'labels': [{'name': label} for label in body.get('labels', [])], 'user': {'login': self.bot_login}, 'state': 'open'}
            assert 'assignees' not in body and 'state' not in body
            self.issues[number] = record
            return deepcopy(record)
        if len(parts) >= 2 and parts[0] in ('issues', 'pulls') and parts[1].isdigit():
            number = int(parts[1])
            record = self.issues.get(number) if parts[0] == 'issues' else None
            if record is None:
                record = next((pr for pr in self.prs.values() if pr['number'] == number), None)
            if record is None:
                raise NotFound()
            if method == 'GET' and len(parts) == 2:
                result = deepcopy(record)
                if parts[0] == 'issues' and number not in self.issues:
                    result['pull_request'] = {'url': record['html_url']}
                return result
            if method == 'PATCH' and len(parts) == 2 and parts[0] == 'issues':
                assert number in self.issues, 'PR bodies/state/head must remain immutable'
                assert set(body) == {'body'}
                record['body'] = body['body']
                return deepcopy(record)
            if method == 'POST' and len(parts) == 3 and parts[0] == 'issues' and parts[2] == 'labels':
                assert set(body) == {'labels'}
                labels = {label['name'] for label in record.get('labels', [])}
                record.setdefault('labels', []).extend({'name': label} for label in body['labels'] if label not in labels)
                return deepcopy(record['labels'])
        if method == 'GET' and route.startswith('/pulls?'):
            target = parse_qs(parsed.query)['base'][0]
            return deepcopy([self.prs[target]] if target in self.prs else [])
        if method == 'POST' and route == '/pulls':
            target = body['base']
            if target == 'develop' and self.fail_develop_once:
                self.fail_develop_once = False
                raise RuntimeError('temporary publication interruption')
            assert target not in self.prs
            assert body['draft'] is False
            assert not body.get('auto_merge')
            number = self._number()
            pr = {'number': number, 'html_url': f'https://github.com/{self.repository}/pull/{number}', 'title': body['title'], 'body': body['body'], 'head': {'ref': body['head'], 'sha': HEAD, 'repo': {'full_name': self.repository}}, 'base': {'ref': target}, 'user': {'login': self.bot_login}, 'state': 'open', 'labels': []}
            self.prs[target] = pr
            return deepcopy(pr)
        raise AssertionError(f'Unexpected GitHub request: {method} {route}')


@pytest.fixture
def alert():
    return SimpleNamespace(identity='a' * 64, app_id='1:123:android:abc', issue_id='issue', app_version='5.2.5')


def cause_issue(github, alert, value=None):
    return publish_issue(github, alert, proposal() if value is None else value, RUN, crashlytics_url=CRASH)


def publish_fix(github, alert, value=None):
    value = proposal() if value is None else value
    issue = cause_issue(github, alert, value)
    return publish(github, alert, value, PARENT, RUN, crashlytics_url=CRASH, issue=issue)


def test_publishes_analyzed_issue_before_same_production_head_paired_prs(alert):
    github = GitHub()
    result = publish_fix(github, alert)
    assert result['head_sha'] == HEAD
    assert result['branch'] == 'fix/crashlytics-' + 'a' * 16
    assert set(result['pull_requests']) == {'production', 'develop'}
    issue = github.issues[result['issue']['number']]
    assert issue['state'] == 'open' and issue['labels'] == [{'name': 'bug'}]
    assert all(text in issue['body'] for text in (proposal()['cause'], proposal()['solution'], proposal()['uncertainties'][0], alert.app_version, alert.app_id, alert.issue_id, CRASH, RUN))
    posts = [body for method, path, body in github.calls if method == 'POST' and path.endswith('/pulls')]
    assert {p['base'] for p in posts} == {'production', 'develop'}
    assert len({p['head'] for p in posts}) == 1
    assert all(TEST in p['body'] and RUN in p['body'] and result['issue']['url'] in p['body'] for p in posts)
    assert all(not re_auto_close(p['body'], result['issue']['number']) for p in posts)
    writes = [path for method, path, _ in github.calls if method != 'GET']
    assert writes[0] == '/repos/example/app/issues'
    assert not any(any(word in path for word in ('/merge', '/check-runs', '/status', '/actions', '/comments')) for _, path, _ in github.calls)
    assert not any(method in ('PATCH', 'PUT', 'DELETE') for method, _, _ in github.calls)
    assert github.commit['commit']['message'] == proposal()['title'] + '\n\nRefs #' + str(result['issue']['number'])
    note_message = github.note_commit['commit']['message']
    assert len(note_message) < 80 and len(note_message.splitlines()) == 1
    assert '{' not in note_message and proposal()['cause'] not in note_message
    assert set(github.note_refs) == {'refs/notes/crashlytics-autofix/' + alert.identity}
    assert github.note_tree[0]['path'] == result['head_sha']
    assert github.note_commit['parents'] == [{'sha': result['head_sha']}]
    app_tree = next(body for method, path, body in github.calls
                    if method == 'POST' and path.endswith('/git/trees') and 'base_tree' in body)
    assert {entry['path'] for entry in app_tree['tree']} == {SOURCE, TEST}
    ref_writes = [body['ref'] for method, path, body in github.calls if method == 'POST' and path.endswith('/git/refs')]
    assert ref_writes == ['refs/notes/crashlytics-autofix/' + alert.identity, 'refs/heads/' + result['branch']]


def re_auto_close(body, number):
    """The related issue is informational, never an auto-close instruction."""
    return re.search(r'(?i)\b(?:fix(?:es|ed)?|clos(?:e[sd]?|ing)|resolv(?:e[sd]?|ing))\s+#' + str(number) + r'\b', body)


def test_issue_retry_and_new_app_version_reuse_without_comments_or_human_note_loss(alert):
    github = GitHub()
    first = cause_issue(github, alert)
    before = len(github.calls)
    assert cause_issue(github, alert) == first
    assert all(method == 'GET' for method, _, _ in github.calls[before:])
    record = github.issues[first['number']]
    record['body'] = 'Human introduction @human\n\n' + record['body'] + '\n\nHuman investigation ghp_human_note'
    record['state'] = 'closed'
    record['labels'].append({'name': 'triaged'})
    newer = SimpleNamespace(**dict(vars(alert), identity='b' * 64, app_version='5.2.6'))
    assert issue_marker(newer) == issue_marker(alert)
    assert cause_issue(github, newer) == first
    assert record['body'].startswith('Human introduction @human\n\n')
    assert record['body'].endswith('\n\nHuman investigation ghp_human_note')
    assert '5.2.6' in record['body']
    assert record['state'] == 'closed' and {'name': 'triaged'} in record['labels']
    assert len(github.issues) == 1
    assert not any('/comments' in path for _, path, _ in github.calls)


def test_human_notes_may_reference_other_firebase_issues_without_changing_binding(alert):
    github = GitHub()
    issue = cause_issue(github, alert)
    note = '\n\nHuman comparison: ' + CRASH.replace('/issues/issue', '/issues/other')
    github.issues[issue['number']]['body'] += note
    assert validate_issue(github, alert, issue)['number'] == issue['number']
    assert cause_issue(github, alert) == issue
    assert github.issues[issue['number']]['body'].endswith(note)
    assert github.issues[issue['number']]['body'].count(ANALYSIS_START) == 1
    assert github.issues[issue['number']]['body'].count(ANALYSIS_END) == 1


def test_issue_does_not_depend_on_valid_patch_files_or_test_paths(alert):
    github = GitHub()
    value = proposal()
    value['files'] = [{'path': '../../private', 'content': ''}]
    value['regression_tests'] = [{'path': 'not-a-test', 'behavior': ''}]
    issue = cause_issue(github, alert, value)
    before = len(github.calls)
    with pytest.raises(AnalysisError):
        publish(github, alert, value, PARENT, RUN, crashlytics_url=CRASH, issue=issue)
    assert len(github.issues) == 1 and github.issues[issue['number']]['state'] == 'open'
    assert github.ref is None and not github.prs
    assert all(method == 'GET' for method, _, _ in github.calls[before:])


def test_complete_analysis_issue_survives_missing_patch_preservation_contracts(alert):
    github = GitHub()
    value = proposal()
    value['preserved_behaviors'] = []
    issue = cause_issue(github, alert, value)
    before = len(github.calls)
    with pytest.raises(AnalysisError):
        publish(github, alert, value, PARENT, RUN, crashlytics_url=CRASH, issue=issue)
    assert len(github.issues) == 1 and github.ref is None and not github.prs
    assert all(method == 'GET' for method, _, _ in github.calls[before:])


def test_invalid_analysis_is_not_published_as_success(alert):
    github = GitHub()
    value = proposal()
    value['cause'] = ''
    with pytest.raises(AnalysisError):
        cause_issue(github, alert, value)
    assert not github.calls and not github.issues


def test_same_native_id_under_other_app_and_human_issue_are_not_seized(alert):
    github = GitHub()
    human = cause_issue(github, alert)
    github.issues[human['number']]['user']['login'] = 'human'
    bot = cause_issue(github, alert)
    assert bot != human
    other = SimpleNamespace(**dict(vars(alert), app_id='1:123:android:different', identity='c' * 64))
    assert issue_marker(other) != issue_marker(alert)
    third = cause_issue(github, other)
    assert third not in (human, bot)
    with pytest.raises(PublicationError, match='binding'):
        validate_issue(github, other, bot)
    with pytest.raises(PublicationError, match='bot-owned'):
        validate_issue(github, alert, human)
    assert len(github.issues) == 3


def test_legacy_bot_issue_reuses_only_exact_firebase_tuple_and_preserves_notes(alert):
    github = GitHub()
    github.issues[10] = {'number': 10, 'html_url': 'https://github.com/example/app/issues/10', 'user': {'login': github.bot_login}, 'body': 'Old analysis\n' + CRASH + '\nHuman follow-up', 'title': 'Old title', 'state': 'closed', 'labels': [{'name': 'triaged'}]}
    issue = cause_issue(github, alert)
    assert issue['number'] == 10 and len(github.issues) == 1
    assert github.issues[10]['body'].startswith('Old analysis\n' + CRASH + '\nHuman follow-up')
    assert github.issues[10]['state'] == 'closed' and github.issues[10]['title'] == 'Old title'
    assert {'name': 'bug'} in github.issues[10]['labels']
    assert validate_issue(github, alert, issue)['number'] == 10


def test_unmarked_issue_requires_authoritative_reuse_before_priority_validation(alert):
    github = GitHub()
    github.issues[10] = {'number': 10, 'html_url': 'https://github.com/example/app/issues/10', 'user': {'login': github.bot_login}, 'body': 'Firebase app ID: `' + alert.app_id + '`\n' + CRASH, 'state': 'open'}
    with pytest.raises(PublicationError, match='binding'):
        validate_issue(github, alert, {'number': 10, 'url': github.issues[10]['html_url']})
    assert cause_issue(github, alert)['number'] == 10


def test_wrong_firebase_tuple_legacy_issue_is_not_seized(alert):
    github = GitHub()
    github.issues[10] = {'number': 10, 'html_url': 'https://github.com/example/app/issues/10', 'user': {'login': github.bot_login}, 'body': CRASH.replace('/project/kap-chat/', '/project/another-app/'), 'state': 'open'}
    before = deepcopy(github.issues[10])
    assert cause_issue(github, alert)['number'] != 10
    assert github.issues[10] == before


def test_duplicate_bot_issue_markers_fail_without_more_writes(alert):
    github = GitHub()
    issue = cause_issue(github, alert)
    github.issues[10] = dict(deepcopy(github.issues[issue['number']]), number=10, html_url='https://github.com/example/app/issues/10')
    before = len(github.calls)
    with pytest.raises(PublicationError, match='Ambiguous'):
        cause_issue(github, alert)
    assert all(method == 'GET' for method, _, _ in github.calls[before:])


def test_pr_with_copied_analysis_marker_is_not_reused_as_an_ordinary_issue(alert):
    github = GitHub()
    result = publish_fix(github, alert)
    copied = github.issues.pop(result['issue']['number'])
    github.prs['production']['body'] = copied['body']
    issue = cause_issue(github, alert)
    assert issue['number'] not in {pr['number'] for pr in github.prs.values()}
    assert validate_issue(github, alert, issue)['number'] == issue['number']


def test_issue_pagination_includes_older_records_and_excludes_prs(alert):
    github = GitHub()
    issue = cause_issue(github, alert)
    for number in range(2, 103):
        github.issues[number] = {'number': number, 'html_url': f'https://github.com/example/app/issues/{number}', 'body': 'Unrelated', 'user': {'login': github.bot_login}, 'state': 'open'}
    assert cause_issue(github, alert) == issue
    assert len(github.issues) == 102


def test_issue_pagination_limit_fails_explicitly_without_creation(alert):
    github = GitHub()
    original = github.rest
    def full_pages(method, path, body=None):
        if method == 'GET' and '/issues?' in path:
            return [{'user': {'login': 'human'}, 'body': ''}] * 100
        return original(method, path, body)
    github.rest = full_pages
    with pytest.raises(PublicationError, match='pagination limit'):
        cause_issue(github, alert)
    assert not github.issues
    assert not any(method != 'GET' for method, _, _ in github.calls)


def test_issue_api_error_is_not_silently_replaced_by_duplicate_or_fake_success(alert):
    github = GitHub()
    original = github.rest
    def denied(method, path, body=None):
        if '/issues?' in path:
            raise RuntimeError('GitHub issue listing forbidden')
        return original(method, path, body)
    github.rest = denied
    with pytest.raises(RuntimeError, match='forbidden'):
        cause_issue(github, alert)
    assert not github.issues and not github.ref


def test_partial_publication_resumes_with_same_issue_without_new_commit(alert):
    github = GitHub()
    github.fail_develop_once = True
    with pytest.raises(RuntimeError, match='interruption'):
        publish_fix(github, alert)
    assert set(github.prs) == {'production'}
    issue = {'number': 1, 'url': github.issues[1]['html_url']}
    first_count = len(github.calls)
    result = resume_publication(github, alert, RUN)
    assert result['issue'] == issue and set(result['pull_requests']) == {'production', 'develop'}
    writes = [(path, body) for method, path, body in github.calls[first_count:] if method != 'GET']
    assert len(writes) == 1 and writes[0][0].endswith('/pulls') and writes[0][1]['base'] == 'develop'
    before = len(github.calls)
    assert resume_publication(github, alert, RUN) == result
    assert all(method == 'GET' for method, _, _ in github.calls[before:])
    assert len(github.issues) == 1


def test_closed_or_failing_ci_pr_and_closed_issue_are_never_reopened(alert):
    github = GitHub()
    result = publish_fix(github, alert)
    github.prs['production']['state'] = 'closed'
    github.prs['production']['mergeable_state'] = 'blocked'
    github.issues[result['issue']['number']]['state'] = 'closed'
    before = len(github.calls)
    resume_publication(github, alert, RUN)
    assert all(method == 'GET' for method, _, _ in github.calls[before:])


def test_foreign_branch_is_not_overwritten(alert):
    github = GitHub()
    publish_fix(github, alert)
    github.commit['author']['login'] = 'other'
    before = len(github.calls)
    with pytest.raises(PublicationError, match='bot-owned'):
        resume_publication(github, alert, RUN)
    assert all(method == 'GET' for method, _, _ in github.calls[before:])


def test_tampered_parent_metadata_rejected(alert):
    github = GitHub()
    publish_fix(github, alert)
    github.commit['parents'] = [{'sha': 'develop-parent'}]
    with pytest.raises(PublicationError, match='metadata'):
        resume_publication(github, alert, RUN)


def test_unsafe_target_rejected_after_issue_before_git_writes(alert):
    github = GitHub()
    issue = cause_issue(github, alert)
    github.tree[0]['mode'] = '120000'
    before = len(github.calls)
    with pytest.raises(PublicationError, match='Unsafe'):
        publish(github, alert, proposal(), PARENT, RUN, crashlytics_url=CRASH, issue=issue)
    assert all(method == 'GET' for method, _, _ in github.calls[before:])
    assert len(github.issues) == 1


def test_public_prose_redacts_credentials_and_unapproved_mentions_in_issue_and_prs(alert):
    github = GitHub()
    value = proposal()
    value['cause'] = 'Contact victim@example.com @outsider @kongwoojin @KYM-P @TTRR1007 Bearer supersecret ghp_abcdef12345'
    value['solution'] += ' token=privatevalue @kongwoojin @KYM-P @TTRR1007'
    result = publish_fix(github, alert, value)
    texts = [github.issues[result['issue']['number']]['body'], *(pr['body'] for pr in github.prs.values())]
    for text in texts:
        assert all(secret not in text for secret in ('victim@example.com', '@outsider', 'supersecret', 'ghp_abcdef12345', 'privatevalue'))
        assert all(allowed in text for allowed in ('@kongwoojin', '@KYM-P', '@TTRR1007'))


def test_model_prose_cannot_turn_related_issues_into_auto_close_commands(alert):
    github = GitHub()
    value = proposal()
    value['title'] = 'Fixes #1'
    value['cause'] += ' Fixes #1; closes example/app#23; resolves https://github.com/example/app/issues/9.'
    publish_fix(github, alert, value)
    for pr in github.prs.values():
        assert 'Fixes #1' not in pr['title'] + pr['body']
        assert 'closes example/app#23' not in pr['body']
        assert 'resolves https://github.com/example/app/issues/9' not in pr['body']
    assert 'Fixes #1' not in github.commit['commit']['message']


def test_missing_branch_returns_none_without_writes(alert):
    github = GitHub()
    assert resume_publication(github, alert, RUN) is None
    assert all(method == 'GET' for method, _, _ in github.calls)


def test_branch_only_interruption_recovers_from_checkpoint(alert):
    github = GitHub()
    original = github.rest
    def interrupt_first_pr(method, path, body=None):
        if method == 'POST' and path.endswith('/pulls'):
            raise RuntimeError('interrupted before first PR')
        return original(method, path, body)
    github.rest = interrupt_first_pr
    with pytest.raises(RuntimeError, match='first PR'):
        publish_fix(github, alert)
    assert github.ref == HEAD and not github.prs and len(github.issues) == 1
    github.rest = original
    before = len(github.calls)
    result = resume_publication(github, alert, RUN)
    assert set(result['pull_requests']) == {'production', 'develop'}
    assert [path for method, path, _ in github.calls[before:] if method != 'GET'] == ['/repos/example/app/pulls', '/repos/example/app/pulls']


def test_unchanged_patch_rejected_before_git_writes(alert):
    github = GitHub()
    issue = cause_issue(github, alert)
    content = proposal()['files'][0]['content'].encode()
    github.tree[0]['sha'] = hashlib.sha1(b'blob ' + str(len(content)).encode() + b'\0' + content).hexdigest()
    before = len(github.calls)
    with pytest.raises(PublicationError, match='unchanged'):
        publish(github, alert, proposal(), PARENT, RUN, crashlytics_url=CRASH, issue=issue)
    assert all(method == 'GET' for method, _, _ in github.calls[before:])


def test_foreign_existing_pr_is_not_modified(alert):
    github = GitHub()
    publish_fix(github, alert)
    github.prs['production']['user']['login'] = 'foreign'
    before = len(github.calls)
    with pytest.raises(PublicationError, match='recorded bot'):
        resume_publication(github, alert, RUN)
    assert all(method == 'GET' for method, _, _ in github.calls[before:])


def test_authoritative_crashlytics_link_is_published_and_recovered(alert):
    github = GitHub()
    result = publish_fix(github, alert)
    assert CRASH in github.issues[result['issue']['number']]['body']
    assert all(CRASH in pr['body'] for pr in github.prs.values())
    assert resume_publication(github, alert, RUN)['issue'] == result['issue']


def test_invalid_crashlytics_link_fails_before_issue_or_git_writes(alert):
    github = GitHub()
    with pytest.raises(PublicationError, match='Crashlytics'):
        publish_issue(github, alert, proposal(), RUN, crashlytics_url='https://other.invalid/private')
    assert not github.calls


@pytest.mark.parametrize('tamper', ['url', 'owner', 'native', 'pull_request'])
def test_issue_binding_is_checked_before_git_writes_and_during_resume(alert, tamper):
    github = GitHub()
    result = publish_fix(github, alert)
    issue = dict(result['issue'])
    if tamper == 'url':
        issue['url'] = 'https://github.com/other/repo/issues/' + str(issue['number'])
    elif tamper == 'owner':
        github.issues[issue['number']]['user']['login'] = 'human'
    elif tamper == 'native':
        github.issues[issue['number']]['body'] = github.issues[issue['number']]['body'].replace(issue_marker(alert), issue_marker(SimpleNamespace(app_id='different-app', issue_id='issue')))
    else:
        github.issues[issue['number']]['pull_request'] = {}
    before = len(github.calls)
    with pytest.raises(PublicationError):
        publish(github, alert, proposal(), PARENT, RUN, crashlytics_url=CRASH, issue=issue)
    assert all(method == 'GET' for method, _, _ in github.calls[before:])
    if tamper != 'url':
        with pytest.raises(PublicationError):
            resume_publication(github, alert, RUN)


def legacy_publication(github, alert):
    branch = 'fix/crashlytics-' + alert.identity[:16]
    body = ('## 원인과 해결\nActual persisted source/caller cause.\n\nPreserved callbacks; original trigger remains uncertain.\n\n'
            + '[Crashlytics 이슈](' + CRASH + ') · [실행 기록](' + RUN + ')')
    metadata = {'identity': alert.identity, 'title': 'Persisted analyzed fix', 'body': body, 'production_sha': PARENT}
    github.ref = HEAD
    github.commit = {'author': {'login': github.bot_login}, 'committer': {'login': github.bot_login}, 'parents': [{'sha': PARENT}], 'commit': {'message': metadata['title'] + '\n\n' + MARKER + json.dumps(metadata, ensure_ascii=False)}}
    for number, target in enumerate(('production', 'develop'), 1):
        github.prs[target] = {'number': number, 'html_url': f'https://github.com/example/app/pull/{number}', 'title': metadata['title'], 'body': body + '\nHuman notes on the PR.', 'head': {'ref': branch, 'sha': HEAD, 'repo': {'full_name': github.repository}}, 'base': {'ref': target}, 'user': {'login': github.bot_login}, 'state': 'closed' if target == 'production' else 'open'}
    return metadata


def test_persisted_v1_analysis_backfills_issue_without_rewriting_old_prs_or_commit(alert):
    github = GitHub()
    metadata = legacy_publication(github, alert)
    old_prs, old_commit = deepcopy(github.prs), deepcopy(github.commit)
    result = resume_publication(github, alert, RUN)
    assert github.prs == old_prs and github.commit == old_commit
    issue = github.issues[result['issue']['number']]
    assert metadata['body'] in issue['body'] and issue_marker(alert) in issue['body']
    assert all(pr['html_url'] in issue['body'] for pr in old_prs.values())
    assert all(result['issue']['url'] not in pr['body'] for pr in github.prs.values())
    assert not any('/comments' in path or '/merge' in path for _, path, _ in github.calls)
    before = len(github.calls)
    assert resume_publication(github, alert, RUN) == result
    assert all(method == 'GET' for method, _, _ in github.calls[before:])
    assert len(github.issues) == 1


def test_persisted_v1_missing_pr_gets_issue_link_without_touching_existing_pr(alert):
    github = GitHub()
    legacy_publication(github, alert)
    del github.prs['develop']
    old = deepcopy(github.prs['production'])
    result = resume_publication(github, alert, RUN)
    assert github.prs['production'] == old
    assert result['issue']['url'] in github.prs['develop']['body']
    assert github.prs['develop']['html_url'] in github.issues[result['issue']['number']]['body']


def test_legacy_recovery_without_authoritative_native_link_fails_explicitly(alert):
    github = GitHub()
    metadata = legacy_publication(github, alert)
    metadata['body'] = 'No authoritative native link.'
    github.commit['commit']['message'] = MARKER + json.dumps(metadata)
    before = len(github.calls)
    with pytest.raises(PublicationError, match='Firebase'):
        resume_publication(github, alert, RUN)
    assert not github.issues
    assert all(method == 'GET' for method, _, _ in github.calls[before:])


def test_persisted_v2_record_resumes_without_rewriting_commit_or_prs(alert):
    github = GitHub()
    result = publish_fix(github, alert)
    metadata = json.loads(github.note_content)
    github.commit['commit']['message'] = metadata['title'] + '\n\n' + CURRENT_MARKER + json.dumps(metadata)
    github.note_refs.clear()
    old_commit, old_prs = deepcopy(github.commit), deepcopy(github.prs)
    before = len(github.calls)
    assert resume_publication(github, alert, RUN) == result
    assert github.commit == old_commit and github.prs == old_prs
    assert all(method == 'GET' for method, _, _ in github.calls[before:])


def test_checkpoint_interruption_restores_branch_without_rebuilding_patch(alert):
    github = GitHub()
    original = github.rest
    def interrupt_branch(method, path, body=None):
        if method == 'POST' and path.endswith('/git/refs') and body['ref'].startswith('refs/heads/'):
            raise RuntimeError('interrupted before application branch')
        return original(method, path, body)
    github.rest = interrupt_branch
    with pytest.raises(RuntimeError, match='application branch'):
        publish_fix(github, alert)
    assert github.note_refs and github.ref is None and not github.prs
    old_note = deepcopy((github.note_refs, github.note_commit, github.note_content))
    github.rest = original
    before = len(github.calls)
    result = resume_publication(github, alert, RUN)
    assert result['head_sha'] == HEAD and set(result['pull_requests']) == {'production', 'develop'}
    assert (github.note_refs, github.note_commit, github.note_content) == old_note
    assert [path for method, path, _ in github.calls[before:] if method != 'GET'] == [
        '/repos/example/app/git/refs', '/repos/example/app/pulls', '/repos/example/app/pulls',
    ]


@pytest.mark.parametrize('tamper', [
    'note_owner', 'note_committer', 'note_parent', 'extra_note', 'note_path', 'note_mode',
    'identity', 'parent', 'issue', 'extra_field', 'unsafe_body', 'app_message',
])
def test_checkpoint_tampering_fails_read_only_before_branch_restoration(alert, tamper):
    github = GitHub()
    publish_fix(github, alert)
    github.ref = None
    github.prs.clear()
    metadata = json.loads(github.note_content)
    if tamper == 'note_owner':
        github.note_commit['author']['login'] = 'human'
    elif tamper == 'note_committer':
        github.note_commit['committer']['login'] = 'human'
    elif tamper == 'note_parent':
        github.note_commit['parents'] = [{'sha': PARENT}]
    elif tamper == 'extra_note':
        github.note_tree.append(dict(github.note_tree[0], path='5' * 40))
    elif tamper == 'note_path':
        github.note_tree[0]['path'] = PARENT
    elif tamper == 'note_mode':
        github.note_tree[0]['mode'] = '120000'
    elif tamper == 'identity':
        metadata['identity'] = 'b' * 64
    elif tamper == 'parent':
        metadata['production_sha'] = '5' * 40
    elif tamper == 'issue':
        metadata['issue'] = {'number': 99, 'url': 'https://github.com/example/app/issues/99'}
    elif tamper == 'extra_field':
        metadata['extra'] = 'not part of the record'
    elif tamper == 'unsafe_body':
        metadata['body'] += '\nBearer private-credential'
    else:
        github.commit['commit']['message'] += '\nUnrecorded changes'
    github.note_content = json.dumps(metadata)
    before = len(github.calls)
    with pytest.raises(PublicationError):
        resume_publication(github, alert, RUN)
    assert github.ref is None and not github.prs
    assert all(method == 'GET' for method, _, _ in github.calls[before:])


def test_checkpoint_native_issue_tampering_does_not_restore_branch(alert):
    github = GitHub()
    result = publish_fix(github, alert)
    github.ref = None
    github.issues[result['issue']['number']]['user']['login'] = 'human'
    before = len(github.calls)
    with pytest.raises(PublicationError, match='bot-owned'):
        resume_publication(github, alert, RUN)
    assert github.ref is None
    assert all(method == 'GET' for method, _, _ in github.calls[before:])


def test_checkpoint_does_not_overwrite_different_application_head(alert):
    github = GitHub()
    publish_fix(github, alert)
    github.ref = '5' * 40
    before = len(github.calls)
    with pytest.raises(PublicationError, match='refusing overwrite'):
        resume_publication(github, alert, RUN)
    assert github.ref == '5' * 40
    assert all(method == 'GET' for method, _, _ in github.calls[before:])


def test_matching_ref_prefix_is_not_accepted_as_exact_checkpoint(alert):
    github = GitHub()
    github.note_refs['refs/notes/crashlytics-autofix/' + alert.identity + '-other'] = '3' * 40
    assert resume_publication(github, alert, RUN) is None
    assert all(method == 'GET' for method, _, _ in github.calls)


def test_concurrent_checkpoint_creation_reuses_immutable_winner(alert):
    winner = GitHub()
    winning_proposal = proposal()
    winning_proposal['solution'] = 'Winning immutable callback solution.'
    publish_fix(winner, alert, winning_proposal)
    winner.ref = None
    winner.prs.clear()
    github = GitHub()
    original = github.rest
    class Conflict(RuntimeError):
        status = 422
    def race_checkpoint(method, path, body=None):
        if method == 'POST' and path.endswith('/git/refs') and body['ref'].startswith('refs/notes/'):
            github.note_refs = deepcopy(winner.note_refs)
            github.note_commit = deepcopy(winner.note_commit)
            github.note_tree = deepcopy(winner.note_tree)
            github.note_content = winner.note_content
            github.commit = deepcopy(winner.commit)
            raise Conflict('Another invocation won')
        return original(method, path, body)
    github.rest = race_checkpoint
    result = publish_fix(github, alert)
    assert result['head_sha'] == HEAD
    assert github.note_content == winner.note_content
    assert all(winning_proposal['solution'] in pr['body'] for pr in github.prs.values())
    assert not any(method in ('PATCH', 'PUT', 'DELETE') for method, _, _ in github.calls)


@pytest.mark.parametrize('foreign', [False, True])
def test_concurrent_branch_creation_never_overwrites_existing_head(alert, foreign):
    github = GitHub()
    original = github.rest
    class Conflict(RuntimeError):
        status = 422
    def race_branch(method, path, body=None):
        if method == 'POST' and path.endswith('/git/refs') and body['ref'].startswith('refs/heads/'):
            github.ref = '5' * 40 if foreign else HEAD
            raise Conflict('Branch appeared concurrently')
        return original(method, path, body)
    github.rest = race_branch
    if foreign:
        with pytest.raises(PublicationError, match='refusing overwrite'):
            publish_fix(github, alert)
        assert github.ref == '5' * 40 and not github.prs
    else:
        assert set(publish_fix(github, alert)['pull_requests']) == {'production', 'develop'}
    assert not any(method in ('PATCH', 'PUT', 'DELETE') for method, _, _ in github.calls)


def test_large_repository_history_cannot_hide_existing_bot_analysis_issue(alert):
    github = GitHub()
    issue = cause_issue(github, alert)
    for number in range(2, 1003):
        github.issues[number] = {
            'number': number, 'html_url': f'https://github.com/example/app/issues/{number}',
            'user': {'login': 'human-maintainer'}, 'body': 'Unrelated human investigation',
            'labels': [], 'state': 'open',
        }
    assert cause_issue(github, alert) == issue
    assert len(github.issues) == 1002
    assert all(record['body'] == 'Unrelated human investigation' for number, record in github.issues.items() if number != issue['number'])


def test_detailed_evidence_is_collapsed_on_issue_not_duplicated_into_prs(alert):
    github = GitHub()
    value = proposal()
    summary = 'Disposing the counter leaves a live callback.'
    evidence = '- Source evidence: Counter.kt:42 unregisters the wrong consumer.'
    value['cause'] = summary + '\n\n' + evidence
    result = publish_fix(github, alert, value)
    body = github.issues[result['issue']['number']]['body']
    visible, _, folded = body.partition('<details>')
    detail, _, _ = folded.partition('</details>')
    assert summary in visible and evidence not in visible
    assert evidence in detail and value['uncertainties'][0] in detail
    for pr in github.prs.values():
        assert summary not in pr['body'] and evidence not in pr['body']
        assert value['uncertainties'][0] not in pr['body']
        assert value['solution'] in pr['body'] and value['preserved_behaviors'][0] in pr['body']
        opening, _, tests = pr['body'].partition('<details>')
        assert TEST not in opening and TEST in tests
    calls = len(github.calls)
    assert resume_publication(github, alert, RUN) == result
    assert all(method == 'GET' for method, _, _ in github.calls[calls:])
