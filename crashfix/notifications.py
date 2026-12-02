"""Promote only independently verified reproductions; never publish raw evidence."""
import re
from urllib.parse import quote
from uuid import NAMESPACE_URL, uuid5

import requests

from .github import GitHubError
from .reproduction import event_fingerprint, verify_report
from .publish import validate_issue

LABEL = 'high priority'
TARGETS = ('production', 'develop')
_SLACK_ERRORS = frozenset({
    'missing_scope', 'not_in_channel', 'channel_not_found', 'invalid_auth',
    'not_authed', 'account_inactive', 'token_revoked', 'restricted_action',
    'is_archived', 'ratelimited', 'msg_too_long', 'no_text', 'invalid_blocks',
    'invalid_arguments', 'fatal_error', 'internal_error', 'request_timeout',
    'ekm_access_denied',
})


def _result(status, **fields):
    return {'status': status, 'priority': 'high', **fields}


def _label(github, root):
    path = root + '/labels/' + quote(LABEL, safe='')
    try:
        label = github.rest('GET', path)
    except GitHubError as error:
        if error.status != 404:
            raise
        try:
            label = github.rest('POST', root + '/labels', {
                'name': LABEL, 'color': 'B60205',
                'description': '동일 Crashlytics 오류가 Actions AVD에서 재현됨',
            })
        except GitHubError as race:
            if race.status != 422:
                raise
            # A concurrent creator may have won. Other validation errors remain failures.
            try:
                label = github.rest('GET', path)
            except GitHubError as missing:
                if missing.status == 404:
                    raise race from None
                raise
    # GitHub label lookup is case-insensitive. Never rename another user's label.
    return isinstance(label, dict) and label.get('name') == LABEL


def promote(github, alert, event, report, publication) -> dict:
    if verify_report(alert, event, report) is not True:
        return {'status': 'not_reproduced'}
    if not publication:
        return _result('no_publication')

    branch = 'fix/crashlytics-' + alert.identity[:16]
    root = '/repos/' + github.repository
    prs = publication.get('pull_requests') if isinstance(publication, dict) else None
    sha = publication.get('head_sha') if isinstance(publication, dict) else None
    if (not isinstance(prs, dict) or set(prs) != set(TARGETS)
            or publication.get('branch') != branch
            or not isinstance(sha, str) or not re.fullmatch(r'[0-9a-f]{40}', sha)):
        return _result('publication_mismatch')

    validated = []
    for target in TARGETS:
        recorded = prs[target]
        number = recorded.get('number') if isinstance(recorded, dict) else None
        if type(number) is not int or number <= 0 or number in [p['number'] for p in validated]:
            return _result('publication_mismatch')
        url = f'https://github.com/{github.repository}/pull/{number}'
        if recorded.get('url') != url:
            return _result('publication_mismatch')
        try:
            pr = github.rest('GET', root + f'/pulls/{number}')
        except GitHubError as error:
            if error.status == 404:
                return _result('publication_mismatch')
            raise
        if (not isinstance(pr, dict) or pr.get('number') != number
                or pr.get('state') != 'open' or pr.get('html_url') != url
                or (pr.get('user') or {}).get('login') != github.bot_login
                or (pr.get('head') or {}).get('ref') != branch
                or (pr.get('head') or {}).get('sha') != sha
                or ((pr.get('head') or {}).get('repo') or {}).get('full_name') != github.repository
                or (pr.get('base') or {}).get('ref') != target
                or ((pr.get('base') or {}).get('repo') or {}).get('full_name') != github.repository
                or not isinstance(pr.get('labels'), list)
                or any(not isinstance(label, dict) or not isinstance(label.get('name'), str)
                       for label in pr['labels'])):
            return _result('publication_mismatch')
        validated.append(pr)

    commit = github.rest('GET', root + '/commits/' + sha)
    if (not isinstance(commit, dict) or commit.get('sha') != sha
            or (commit.get('author') or {}).get('login') != github.bot_login
            or (commit.get('committer') or {}).get('login') != github.bot_login):
        return _result('publication_mismatch')

    # Validate the complete pair before the first write; POST adds without replacing labels.
    if not _label(github, root):
        return _result('label_conflict')
    for pr in validated:
        if LABEL not in {label['name'] for label in pr['labels']}:
            github.rest('POST', root + f"/issues/{pr['number']}/labels", {'labels': [LABEL]})
    return _result('promoted', pull_requests=prs)


def promote_issue(github, alert, event, report, issue) -> dict:
    if verify_report(alert, event, report) is not True:
        return {'status': 'not_reproduced'}
    current = validate_issue(github, alert, issue)
    labels = current.get('labels', [])
    if (not isinstance(labels, list)
            or any(not isinstance(label, dict) or not isinstance(label.get('name'), str) for label in labels)):
        raise ValueError('Invalid analyzed issue labels')
    root = '/repos/' + github.repository
    if not _label(github, root):
        return _result('label_conflict')
    if LABEL not in {label['name'] for label in labels}:
        github.rest('POST', root + f"/issues/{issue['number']}/labels", {'labels': [LABEL]})
    return _result('promoted', issue=issue)


def _links(alert, run_url, crashlytics_url):
    return (
        isinstance(alert.issue_id, str)
        and re.fullmatch(r'[A-Za-z0-9_-]{1,128}', alert.issue_id)
        and isinstance(run_url, str)
        and re.fullmatch(r'https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/actions/runs/[0-9]+', run_url)
        and isinstance(crashlytics_url, str)
        and re.fullmatch(r'https://console\.firebase\.google\.com/project/[A-Za-z0-9-]+/crashlytics/app/android:[A-Za-z0-9_.]+/issues/[A-Za-z0-9_-]+', crashlytics_url)
        and crashlytics_url.endswith('/issues/' + quote(alert.issue_id, safe=''))
    )


def notify(session, token, channel, alert, event, report, run_url, crashlytics_url) -> dict:
    if verify_report(alert, event, report) is not True:
        return {'status': 'not_reproduced'}
    if not isinstance(token, str) or not token.strip() or not isinstance(channel, str) or not channel.strip():
        return _result('not_configured')
    if not re.fullmatch(r'[CG][A-Z0-9]{8,}', channel) or any(char.isspace() or ord(char) < 32 for char in token):
        return _result('invalid_configuration')
    if not _links(alert, run_url, crashlytics_url):
        return _result('invalid_links')

    # No model prose, raw title, stack, breadcrumbs, or Slack-interpreted user text.
    text = ('[높은 우선순위] Actions AVD에서 동일 오류 재현을 확인했습니다.\n'
            + 'Crashlytics 이슈 ID: ' + alert.issue_id + '\n'
            + '<' + crashlytics_url + '|Firebase Crashlytics> · <' + run_url + '|GitHub Actions>')
    payload = {
        'channel': channel, 'text': text, 'unfurl_links': False, 'unfurl_media': False,
        'link_names': False,
        'client_msg_id': str(uuid5(NAMESPACE_URL, 'crashfix-reproduced:' + alert.identity + ':' + event_fingerprint(event))),
    }
    try:
        response = session.post('https://slack.com/api/chat.postMessage',
                                headers={'Authorization': 'Bearer ' + token}, json=payload, timeout=30)
    except requests.RequestException:
        return _result('transport_error')
    if not 200 <= response.status_code < 300:
        return _result('http_error', http_status=response.status_code)
    try:
        value = response.json()
    except ValueError:
        return _result('invalid_response')
    if not isinstance(value, dict):
        return _result('invalid_response')
    if value.get('ok') is not True:
        code = value.get('error')
        return _result('slack_error', error=code if isinstance(code, str) and code in _SLACK_ERRORS else 'unknown_error')
    ts = value.get('ts')
    if value.get('channel') != channel or not isinstance(ts, str) or not re.fullmatch(r'[0-9]+\.[0-9]+', ts):
        return _result('invalid_response')
    return _result('sent', channel=channel, ts=ts)
