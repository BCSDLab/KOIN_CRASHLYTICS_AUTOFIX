import hashlib
from copy import deepcopy
from dataclasses import replace
from uuid import UUID

import pytest
import requests

from crashfix.github import GitHubError
from crashfix.models import Alert
from crashfix.notifications import notify, promote, promote_issue
from crashfix.reproduction import event_fingerprint, verify_report
from crashfix.publish import PublicationError, issue_marker


ALERT = Alert('native-issue', '1:123:android:abc', '5.2.5', 'delivery',
              '2026-12-02T04:44:11Z', '<!channel> @everyone token=private', '', 'nonfatal')
HEAD = '2' * 40
BRANCH = 'fix/crashlytics-' + ALERT.identity[:16]
RUN = 'https://github.com/example/app/actions/runs/123'
CRASH = 'https://console.firebase.google.com/project/koin/crashlytics/app/android:in.koreatech.koin/issues/native-issue'
CHANNEL = 'C12345678'
TOKEN = 'xoxb-test-secret'


@pytest.fixture
def evidence():
    event = {
        'eventId': 'event-1',
        'name': 'projects/123/apps/' + ALERT.app_id + '/events/event-1',
        'issue': {'id': ALERT.issue_id},
        'version': {'displayVersion': ALERT.app_version, 'buildVersion': '45'},
        'type': 'NON_FATAL',
        'exceptions': [{
            'type': 'java.lang.IllegalStateException', 'reason': 'HTTP 401',
            'frames': [{'symbol': 'in.koreatech.koin.Client.receive'},
                       {'symbol': 'in.koreatech.koin.Screen.load'}],
        }],
    }
    observer = {
        'schema': 1, 'package': 'in.koreatech.koin', 'process': 'in.koreatech.koin',
        'pid': 123, 'hook': 'FirebaseCrashlytics.recordException(Throwable)',
    }
    report = {
        'status': 'reproduced', 'alert_identity': ALERT.identity,
        'event_id': event['eventId'], 'event_fingerprint': event_fingerprint(event),
        'package': 'in.koreatech.koin', 'version': deepcopy(event['version']),
        'actions_executed': 1, 'limitations': [],
        'observation': {
            'package': 'in.koreatech.koin', 'process': 'in.koreatech.koin',
            'pid': 123, 'observer': observer, 'kind': 'nonfatal',
            'capture': 'frida_record_exception', 'complete': True,
            'exceptions': [{
                'type': 'java.lang.IllegalStateException',
                'message_sha256': hashlib.sha256(b'HTTP 401').hexdigest(),
                'frames': [
                    {'symbol': 'in.koreatech.koin.Client.receive', 'file': None, 'line': None},
                    {'symbol': 'in.koreatech.koin.Screen.load', 'file': None, 'line': None},
                ],
            }],
        },
    }
    assert verify_report(ALERT, event, report) is True
    return event, report


class GitHub:
    repository = 'example/app'
    bot_login = 'crashfix[bot]'

    def __init__(self):
        self.calls = []
        self.label = {'name': 'high priority', 'color': '123456', 'description': 'User metadata'}
        self.create_error = None
        self.commit = {'sha': HEAD, 'author': {'login': self.bot_login}, 'committer': {'login': 'web-flow'},
                       'commit': {'verification': {'verified': True, 'reason': 'valid'}}}
        self.issue = {
            'number': 31, 'html_url': 'https://github.com/example/app/issues/31', 'state': 'open',
            'user': {'login': self.bot_login}, 'body': issue_marker(ALERT) + '\n원인 분석',
            'labels': [{'name': 'bug'}, {'name': 'existing-user-label'}],
        }
        self.prs = {
            number: {'number': number, 'html_url': f'https://github.com/example/app/pull/{number}',
                     'state': 'open', 'user': {'login': self.bot_login},
                     'head': {'ref': BRANCH, 'sha': HEAD, 'repo': {'full_name': self.repository}},
                     'base': {'ref': target, 'repo': {'full_name': self.repository}},
                     'labels': [{'name': 'existing-user-label'}]}
            for number, target in ((21, 'production'), (22, 'develop'))
        }

    def rest(self, method, path, body=None):
        self.calls.append((method, path, deepcopy(body)))
        root = '/repos/' + self.repository
        assert path.startswith(root + '/')
        route = path[len(root):]
        if method == 'GET' and route == '/issues/31':
            return deepcopy(self.issue)
        if method == 'POST' and route == '/issues/31/labels':
            assert body == {'labels': ['high priority']}
            assert {'name': 'high priority'} not in self.issue['labels']
            self.issue['labels'].append({'name': 'high priority'})
            return deepcopy(self.issue['labels'])
        if method == 'GET' and route.startswith('/pulls/'):
            number = int(route.split('/')[-1])
            if number not in self.prs:
                raise GitHubError(404, 'GET')
            return deepcopy(self.prs[number])
        if method == 'GET' and route == '/commits/' + HEAD:
            return deepcopy(self.commit)
        if method == 'GET' and route == '/labels/high%20priority':
            if self.label is None:
                raise GitHubError(404, 'GET')
            return deepcopy(self.label)
        if method == 'POST' and route == '/labels':
            if self.create_error:
                if self.create_error == 'race':
                    self.label = {'name': 'high priority', 'color': '654321', 'description': 'Concurrent creator'}
                raise GitHubError(422, 'POST')
            assert self.label is None
            self.label = deepcopy(body)
            return deepcopy(self.label)
        if method == 'POST' and route in ('/issues/21/labels', '/issues/22/labels'):
            assert body == {'labels': ['high priority']}
            pr = self.prs[int(route.split('/')[2])]
            assert {'name': 'high priority'} not in pr['labels'], 'Duplicate append'
            pr['labels'].append({'name': 'high priority'})
            return deepcopy(pr['labels'])
        raise AssertionError(f'Unexpected mutation or lookup: {method} {route}')


class Session:
    def __init__(self, status=200, value=None, error=None):
        self.calls = []
        self.status = status
        self.value = value if value is not None else {'ok': True, 'channel': CHANNEL, 'ts': '1234567890.123456'}
        self.error = error

    def post(self, url, **kwargs):
        self.calls.append((url, deepcopy(kwargs)))
        if self.error:
            raise self.error
        return self

    @property
    def status_code(self):
        return self.status

    def json(self):
        if isinstance(self.value, Exception):
            raise self.value
        return deepcopy(self.value)


@pytest.fixture
def publication():
    return {'branch': BRANCH, 'head_sha': HEAD, 'pull_requests': {
        'production': {'number': 21, 'url': 'https://github.com/example/app/pull/21'},
        'develop': {'number': 22, 'url': 'https://github.com/example/app/pull/22'},
    }}


def test_promotes_both_exact_prs_additively_and_idempotently(evidence, publication):
    event, report = evidence
    github = GitHub()
    original_metadata = deepcopy(github.label)
    for _ in range(2):
        result = promote(github, ALERT, event, report, publication)
        assert result['status'] == 'promoted'
        assert result['priority'] == 'high'
    assert github.label == original_metadata
    assert [path for method, path, _ in github.calls if method == 'POST'] == [
        '/repos/example/app/issues/21/labels', '/repos/example/app/issues/22/labels']
    assert all(pr['labels'] == [{'name': 'existing-user-label'}, {'name': 'high priority'}]
               for pr in github.prs.values())


@pytest.mark.parametrize('race', [False, True])
def test_creates_missing_label_or_accepts_concurrent_creator(evidence, publication, race):
    event, report = evidence
    github = GitHub()
    github.label = None
    github.create_error = 'race' if race else None
    assert promote(github, ALERT, event, report, publication)['status'] == 'promoted'
    creates = [body for method, path, body in github.calls if method == 'POST' and path.endswith('/labels') and '/issues/' not in path]
    assert len(creates) == 1 and creates[0]['name'] == 'high priority'
    if race:
        assert github.label['description'] == 'Concurrent creator'


def test_label_validation_error_is_not_misreported_as_race(evidence, publication):
    event, report = evidence
    github = GitHub()
    github.label = None
    github.create_error = 'invalid'
    with pytest.raises(GitHubError) as raised:
        promote(github, ALERT, event, report, publication)
    assert raised.value.status == 422
    assert all('/issues/' not in path for _, path, _ in github.calls)


def test_does_not_rename_case_insensitive_existing_user_label(evidence, publication):
    event, report = evidence
    github = GitHub()
    github.label['name'] = 'High Priority'
    assert promote(github, ALERT, event, report, publication)['status'] == 'label_conflict'
    assert all(method == 'GET' for method, _, _ in github.calls)


@pytest.mark.parametrize('field,bad', [
    ('state', 'closed'), ('user', {'login': 'other-user'}),
    ('head.ref', 'fix/unrelated'), ('head.sha', '3' * 40),
    ('head.repo', {'full_name': 'outside/fork'}), ('base.ref', 'production'),
    ('base.repo', {'full_name': 'outside/repository'}),
    ('html_url', 'https://evil.invalid/pull/22'), ('number', 99),
    ('labels', None),
])
def test_wrong_second_pr_never_mutates_either_target(evidence, publication, field, bad):
    event, report = evidence
    github = GitHub()
    location = github.prs[22]
    parts = field.split('.')
    for part in parts[:-1]:
        location = location[part]
    location[parts[-1]] = bad
    result = promote(github, ALERT, event, report, publication)
    assert result == {'status': 'publication_mismatch', 'priority': 'high'}
    assert all(method == 'GET' for method, _, _ in github.calls)


@pytest.mark.parametrize('field', ['author', 'committer'])
def test_wrong_head_commit_owner_is_not_promoted(evidence, publication, field):
    event, report = evidence
    github = GitHub()
    github.commit[field] = {'login': 'user'}
    assert promote(github, ALERT, event, report, publication)['status'] == 'publication_mismatch'
    assert all(method == 'GET' for method, _, _ in github.calls)


@pytest.mark.parametrize('mutation', ['branch', 'sha', 'duplicate_pr', 'url', 'incomplete', 'invalid_number'])
def test_untrusted_publication_cannot_select_unrelated_prs(evidence, publication, mutation):
    event, report = evidence
    if mutation == 'branch':
        publication['branch'] = 'fix/something-else'
    elif mutation == 'sha':
        publication['head_sha'] = '../other'
    elif mutation == 'duplicate_pr':
        publication['pull_requests']['develop'] = deepcopy(publication['pull_requests']['production'])
    elif mutation == 'url':
        publication['pull_requests']['develop']['url'] = 'https://evil.invalid/22'
    elif mutation == 'incomplete':
        del publication['pull_requests']['develop']
    else:
        publication['pull_requests']['production']['number'] = True
    github = GitHub()
    assert promote(github, ALERT, event, report, publication)['status'] == 'publication_mismatch'
    assert all(method == 'GET' for method, _, _ in github.calls)


def test_reproduction_stays_high_priority_without_a_publication(evidence):
    event, report = evidence
    github = GitHub()
    assert promote(github, ALERT, event, report, None) == {'status': 'no_publication', 'priority': 'high'}
    assert github.calls == []


@pytest.mark.parametrize('token,channel', [('', CHANNEL), (TOKEN, ''), (None, CHANNEL), (TOKEN, None), (' ', CHANNEL)])
def test_slack_missing_configuration_does_not_send(evidence, token, channel):
    event, report = evidence
    session = Session()
    assert notify(session, token, channel, ALERT, event, report, RUN, CRASH) == {'status': 'not_configured', 'priority': 'high'}
    assert session.calls == []


def test_slack_posts_only_safe_korean_issue_links_and_no_raw_evidence(evidence):
    event, report = evidence
    session = Session()
    result = notify(session, TOKEN, CHANNEL, ALERT, event, report, RUN, CRASH)
    assert result == {'status': 'sent', 'priority': 'high', 'channel': CHANNEL, 'ts': '1234567890.123456'}
    url, request = session.calls[0]
    assert url == 'https://slack.com/api/chat.postMessage'
    assert request['headers'] == {'Authorization': 'Bearer ' + TOKEN}
    text = request['json']['text']
    assert '동일 오류 재현' in text and ALERT.issue_id in text and RUN in text and CRASH in text
    assert '<!channel>' not in text and '@everyone' not in text and 'token=' not in text
    assert 'breadcrumbs' not in text and 'exceptions' not in text and TOKEN not in str(result)
    assert request['json']['unfurl_links'] is False and request['json']['link_names'] is False
    assert UUID(request['json']['client_msg_id']).version == 5
    repeated = Session()
    notify(repeated, TOKEN, CHANNEL, replace(ALERT, alert_id='redelivery'), event, report, RUN, CRASH)
    assert repeated.calls[0][1]['json']['client_msg_id'] == request['json']['client_msg_id']


@pytest.mark.parametrize('error', ['missing_scope', 'not_in_channel', 'invalid_auth'])
def test_slack_http_200_failure_is_not_sent(evidence, error):
    event, report = evidence
    session = Session(value={'ok': False, 'error': error, 'needed': TOKEN, 'response_metadata': {'secret': TOKEN}})
    assert notify(session, TOKEN, CHANNEL, ALERT, event, report, RUN, CRASH) == {
        'status': 'slack_error', 'priority': 'high', 'error': error}
    assert len(session.calls) == 1


@pytest.mark.parametrize('status', [401, 429, 500])
def test_slack_http_errors_do_not_expose_body_or_retry(evidence, status):
    event, report = evidence
    session = Session(status=status, value={'ok': True, 'secret': TOKEN})
    assert notify(session, TOKEN, CHANNEL, ALERT, event, report, RUN, CRASH) == {
        'status': 'http_error', 'priority': 'high', 'http_status': status}
    assert len(session.calls) == 1


@pytest.mark.parametrize('value', [
    {'ok': False, 'error': TOKEN}, {'ok': True},
    {'ok': True, 'channel': 'C99999999', 'ts': '123.456'},
    {'ok': True, 'channel': CHANNEL, 'ts': TOKEN},
    {'ok': 'true', 'channel': CHANNEL, 'ts': '123.456'}, [], ValueError('private-body'),
])
def test_invalid_slack_success_and_unknown_errors_are_sanitized(evidence, value):
    event, report = evidence
    session = Session(value=value)
    result = notify(session, TOKEN, CHANNEL, ALERT, event, report, RUN, CRASH)
    assert result['status'] in {'slack_error', 'invalid_response'}
    assert TOKEN not in str(result) and 'private-body' not in str(result)
    assert len(session.calls) == 1


def test_transport_error_does_not_expose_request_or_token(evidence):
    event, report = evidence
    session = Session(error=requests.RequestException(TOKEN))
    assert notify(session, TOKEN, CHANNEL, ALERT, event, report, RUN, CRASH) == {'status': 'transport_error', 'priority': 'high'}
    assert len(session.calls) == 1


@pytest.mark.parametrize('run,crash', [
    ('https://github.com.evil.invalid/example/app/actions/runs/123', CRASH),
    (RUN + '?token=private', CRASH), (RUN + '#<!channel>', CRASH),
    (RUN.replace('https://', 'https://user:private@'), CRASH),
    (RUN, CRASH.replace('console.firebase.google.com', 'evil.invalid')),
    (RUN, CRASH + '?token=private'), (RUN, CRASH.replace('native-issue', 'other-issue')),
])
def test_slack_rejects_non_authoritative_links(evidence, run, crash):
    event, report = evidence
    session = Session()
    assert notify(session, TOKEN, CHANNEL, ALERT, event, report, run, crash)['status'] == 'invalid_links'
    assert session.calls == []


@pytest.mark.parametrize('token,channel', [(TOKEN, '<!channel>'), (TOKEN + '\nsecret', CHANNEL)])
def test_slack_invalid_configuration_never_reaches_network(evidence, token, channel):
    event, report = evidence
    session = Session()
    assert notify(session, token, channel, ALERT, event, report, RUN, CRASH)['status'] == 'invalid_configuration'
    assert session.calls == []


@pytest.mark.parametrize('status', ['reproduced', 'inconclusive', 'not_reproduced', 'failed'])
def test_model_status_or_priority_claim_alone_never_promotes_or_posts(publication, status):
    event = {'exceptions': [{'type': 'java.lang.IllegalStateException'}]}
    report = {'status': status, 'priority': 'high', 'same_error': True}
    github, session = GitHub(), Session()
    assert promote(github, ALERT, event, report, publication) == {'status': 'not_reproduced'}
    assert notify(session, TOKEN, CHANNEL, ALERT, event, report, RUN, CRASH) == {'status': 'not_reproduced'}
    assert github.calls == [] and session.calls == []


@pytest.mark.parametrize('mismatch', ['alert', 'event', 'status'])
def test_verified_report_must_still_bind_current_alert_event_and_status(evidence, publication, mismatch):
    event, report = evidence
    alert = ALERT
    event, report = deepcopy(event), deepcopy(report)
    if mismatch == 'alert':
        alert = replace(ALERT, issue_id='unrelated-native-issue')
    elif mismatch == 'event':
        event['occurrence_id'] = 'different-occurrence'
    else:
        report['status'] = 'inconclusive'
    assert verify_report(alert, event, report) is False
    github, session = GitHub(), Session()
    assert promote(github, alert, event, report, publication) == {'status': 'not_reproduced'}
    assert notify(session, TOKEN, CHANNEL, alert, event, report, RUN, CRASH) == {'status': 'not_reproduced'}
    assert github.calls == [] and session.calls == []


def test_missing_actual_paired_pr_never_labels_remaining_pr(evidence, publication):
    event, report = evidence
    github = GitHub()
    del github.prs[22]
    assert promote(github, ALERT, event, report, publication)['status'] == 'publication_mismatch'
    assert all(method == 'GET' for method, _, _ in github.calls)


def test_already_labeled_production_only_adds_develop_label(evidence, publication):
    event, report = evidence
    github = GitHub()
    github.prs[21]['labels'].append({'name': 'high priority'})
    assert promote(github, ALERT, event, report, publication)['status'] == 'promoted'
    assert [path for method, path, _ in github.calls if method == 'POST'] == [
        '/repos/example/app/issues/22/labels']


def test_label_permission_error_is_not_treated_as_absent_label(evidence, publication):
    event, report = evidence

    class DeniedGitHub(GitHub):
        def rest(self, method, path, body=None):
            if '/labels/high%20priority' in path:
                self.calls.append((method, path, body))
                raise GitHubError(403, 'GET')
            return super().rest(method, path, body)

    github = DeniedGitHub()
    with pytest.raises(GitHubError) as raised:
        promote(github, ALERT, event, report, publication)
    assert raised.value.status == 403
    assert all(method == 'GET' for method, _, _ in github.calls)


@pytest.mark.parametrize('field,bad', [
    ('type', 'java.lang.NullPointerException'),
    ('message_sha256', hashlib.sha256(b'different observed reason').hexdigest()),
    ('frames', [{'symbol': 'in.koreatech.koin.Other.load', 'file': None, 'line': None}]),
])
def test_actual_different_observed_error_is_not_high_priority(evidence, publication, field, bad):
    event, report = evidence
    report['observation']['exceptions'][0][field] = bad
    assert verify_report(ALERT, event, report) is False
    github, session = GitHub(), Session()
    assert promote(github, ALERT, event, report, publication) == {'status': 'not_reproduced'}
    assert notify(session, TOKEN, CHANNEL, ALERT, event, report, RUN, CRASH) == {'status': 'not_reproduced'}
    assert github.calls == [] and session.calls == []


def test_reproduced_analysis_issue_is_high_priority_without_any_pr(evidence):
    event, report = evidence
    github = GitHub()
    issue = {'number': 31, 'url': 'https://github.com/example/app/issues/31'}
    for _ in range(2):
        result = promote_issue(github, ALERT, event, report, issue)
        assert result['status'] == 'promoted' and result['priority'] == 'high'
    assert github.issue['labels'] == [
        {'name': 'bug'}, {'name': 'existing-user-label'}, {'name': 'high priority'}]
    assert github.issue['state'] == 'open'
    assert not any('/pulls/' in path for _, path, _ in github.calls)


@pytest.mark.parametrize('change', ['foreign_author', 'different_crash', 'pull_request'])
def test_priority_cannot_seize_an_unrelated_or_non_issue_target(evidence, change):
    event, report = evidence
    github = GitHub()
    if change == 'foreign_author':
        github.issue['user']['login'] = 'human-maintainer'
    elif change == 'different_crash':
        github.issue['body'] = 'Unrelated issue'
    else:
        github.issue['pull_request'] = {'url': 'https://api.github.com/repos/example/app/pulls/31'}
    with pytest.raises(PublicationError):
        promote_issue(github, ALERT, event, report, {'number': 31, 'url': 'https://github.com/example/app/issues/31'})
    assert all(method == 'GET' for method, _, _ in github.calls)


def test_non_reproduced_error_does_not_promote_analysis_issue(evidence):
    event, report = evidence
    report['status'] = 'inconclusive'
    github = GitHub()
    assert promote_issue(github, ALERT, event, report, {'number': 31, 'url': 'https://github.com/example/app/issues/31'}) == {'status': 'not_reproduced'}
    assert not github.calls


@pytest.mark.parametrize('verification', [
    {}, {'verified': False, 'reason': 'valid'}, {'verified': True, 'reason': 'unknown_key'},
])
def test_unsigned_or_invalid_webflow_commit_is_not_promoted(evidence, publication, verification):
    event, report = evidence
    github = GitHub()
    github.commit['commit']['verification'] = verification
    assert promote(github, ALERT, event, report, publication)['status'] == 'publication_mismatch'
    assert all(method == 'GET' for method, _, _ in github.calls)
