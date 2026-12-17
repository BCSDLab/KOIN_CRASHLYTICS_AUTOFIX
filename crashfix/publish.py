"""Publish verified changes to develop without changing an existing PR."""
import hashlib
import json
import re
from urllib.parse import quote

from .analysis import _is_test, validate_path, validate_proposal
from .github import is_bot_commit
from .verification import manifest_digest

ANALYSIS_START = '<!-- Crashfix-Cause-Analysis:start -->'
ANALYSIS_END = '<!-- Crashfix-Cause-Analysis:end -->'
ISSUE_PREFIX = '<!-- Crashfix-Cause-Issue-v1:'
FIREBASE_URL = re.compile(r'https://console\.firebase\.google\.com/project/[A-Za-z0-9-]+/crashlytics/app/android:[A-Za-z0-9_.]+/issues/[A-Za-z0-9_-]+')
SHA = re.compile(r'[0-9a-f]{40}')


class PublicationError(RuntimeError):
    pass


def _branch(alert):
    return 'fix/crashlytics-' + alert.identity[:16]


def _base(github):
    return '/repos/' + github.repository


def _get_optional(github, path):
    try:
        return github.rest('GET', path)
    except Exception as error:
        if getattr(error, 'status', None) == 404:
            return None
        raise


def _public(text):
    # Model prose must never become a vehicle for arbitrary GitHub pings or secrets.
    text = re.sub(r'[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}', '[비공개 이메일]', str(text))
    text = re.sub(r'\b(?:gh[pousr]_[A-Za-z0-9_]+|github_pat_[A-Za-z0-9_]+|sk-[A-Za-z0-9_-]+|eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)\b', '[비공개 토큰]', text)
    text = re.sub(r'(?i)\b(bearer\s+|(?:token|password|secret|api[_-]?key)\s*[:=]\s*)[^\s,;]+', '[비공개 인증정보]', text)
    return re.sub(r'(?<![\w])@([A-Za-z0-9_-]+(?:/[A-Za-z0-9_-]+)?)', lambda m: m.group() if m[1] in {'kongwoojin', 'KYM-P', 'TTRR1007'} else m[1], text)


def _without_closing_commands(text):
    # Related issues stay informational, even if model prose uses GitHub's
    # closing syntax. Do not apply this to immutable v1 recovery records.
    return re.sub(
        r'(?i)\b(?:close[sd]?|fix(?:es|ed)?|resolve[sd]?)\s+'
        r'(?=(?:#[1-9][0-9]*|[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+#[1-9][0-9]*|https://github\.com/))',
        '관련 ', text)


def _run_url(url):
    if not isinstance(url, str) or not re.fullmatch(r'https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/actions/runs/[0-9]+', url):
        raise PublicationError('Invalid Actions run URL')
    return url


def _crash_url(alert, url):
    if not isinstance(url, str) or not FIREBASE_URL.fullmatch(url) or not url.endswith('/issues/' + quote(alert.issue_id, safe='')):
        raise PublicationError('Invalid authoritative Crashlytics issue URL')
    return url


def _firebase_urls(body):
    return set(re.findall('(' + FIREBASE_URL.pattern + r')(?=$|[\s)>\]`])', body))


def issue_marker(alert):
    binding = json.dumps([alert.app_id, alert.issue_id], separators=(',', ':'))
    return ISSUE_PREFIX + hashlib.sha256(binding.encode()).hexdigest() + ' -->'


def _descriptor(github, value, kind):
    if not isinstance(value, dict) or set(value) != {'number', 'url'}:
        raise PublicationError('Invalid ' + kind + ' descriptor')
    number = value['number']
    expected = 'https://github.com/' + github.repository + '/' + kind + '/' + str(number)
    if type(number) is not int or number < 1 or value['url'] != expected:
        raise PublicationError('Invalid ' + kind + ' URL or number')
    return {'number': number, 'url': value['url']}


def _legacy_matches(alert, body, crashlytics_url):
    if ISSUE_PREFIX in body:
        return False
    if _firebase_urls(body) != {crashlytics_url}:
        return False
    # An unmarked bot issue needs the exact authoritative Firebase tuple.
    return not re.search(r'Firebase app ID:\s*`(?!' + re.escape(alert.app_id) + r'`)[^`]+`', body)


def _native_body(alert, body, crashlytics_url=None):
    markers = re.findall(r'<!-- Crashfix-Cause-Issue-v1:[0-9a-f]{64} -->', body)
    if markers != [issue_marker(alert)] or body.count(ISSUE_PREFIX) != 1:
        raise PublicationError('Cause issue has a different native app/issue binding')
    region = body
    if ANALYSIS_START in body or ANALYSIS_END in body:
        if (body.count(ANALYSIS_START) != 1 or body.count(ANALYSIS_END) != 1
                or body.index(ANALYSIS_END) < body.index(ANALYSIS_START)):
            raise PublicationError('Ambiguous managed cause analysis block')
        region = body.split(ANALYSIS_START, 1)[1].split(ANALYSIS_END, 1)[0]
    if crashlytics_url is not None and crashlytics_url not in _firebase_urls(region):
        raise PublicationError('Cause issue has a different Firebase app tuple')


def _issue_record(github, alert, descriptor, record, *, crashlytics_url=None):
    descriptor = _descriptor(github, descriptor, 'issues')
    if (not isinstance(record, dict) or 'pull_request' in record
            or record.get('number') != descriptor['number']
            or record.get('html_url') != descriptor['url']
            or record.get('user', {}).get('login') != github.bot_login):
        raise PublicationError('Cause issue is not an ordinary bot-owned issue')
    body = record.get('body') or ''
    if not isinstance(body, str):
        raise PublicationError('Invalid cause issue body')
    if ISSUE_PREFIX in body:
        _native_body(alert, body, crashlytics_url)
    elif crashlytics_url is None or not _legacy_matches(alert, body, crashlytics_url):
        raise PublicationError('Cause issue has no verified native app/issue binding')
    return record


def validate_issue(github, alert, issue):
    """Fetch and verify the ordinary bot issue before any additive mutation."""
    descriptor = _descriptor(github, issue, 'issues')
    record = github.rest('GET', _base(github) + '/issues/' + str(descriptor['number']))
    return _issue_record(github, alert, descriptor, record)


def _verified_files(proposal, base_sha, proof):
    files = proposal['files']
    manifest = [{'path': item['path'], 'sha256': hashlib.sha256(item['content'].encode()).hexdigest()}
                for item in files]
    if (not isinstance(base_sha, str) or not SHA.fullmatch(base_sha)
            or proof['state'] != 'passed' or proof['baseSha'] != base_sha
            or proof['manifestSha256'] != manifest_digest(manifest)):
        raise PublicationError('Verification does not bind this candidate')
    return files


def _pull(github, pr, branch, head):
    if (pr.get('draft') is not False or pr.get('user', {}).get('login') != github.bot_login
            or pr.get('base', {}).get('ref') != 'develop'
            or pr.get('head', {}).get('ref') != branch or pr.get('head', {}).get('sha') != head
            or pr.get('head', {}).get('repo', {}).get('full_name') != github.repository):
        raise PublicationError('Existing PR does not match the verified bot publication')
    return _descriptor(github, {'number': pr.get('number'), 'url': pr.get('html_url')}, 'pull')


def _body(alert, proposal, base_sha, proof, run_url, crashlytics_url):
    text = ('## 변경 사항\n' + _public(proposal['solution'])
            + '\n\n## 독립 검증\n- 기준: `production` / `' + base_sha + '`\n'
            + '\n'.join('- [x] ' + check for check in proof['passedChecks'])
            + '\n\n## 미검증 범위\n'
            + '\n'.join('- ' + check for check in proof['unverifiedChecks'])
            + '\n\n`develop`과의 통합은 이 PR의 CI에서 확인합니다. 자동 병합하지 않습니다.'
            + '\n\n[분석 실행](' + _run_url(run_url) + ') · [Crashlytics](' + _crash_url(alert, crashlytics_url) + ')')
    if len(text) > 60_000:
        raise PublicationError('Publication explanation exceeds GitHub body limit')
    return _without_closing_commands(text)


def publish(github, alert, proposal, base_sha, proof, run_url, *, crashlytics_url):
    validate_proposal(proposal)
    files = _verified_files(proposal, base_sha, proof)
    body = _body(alert, proposal, base_sha, proof, run_url, crashlytics_url)
    title = _without_closing_commands(_public(proposal['title']).replace('\n', ' ').replace('\r', ' ')[:200])
    root = _base(github)
    branch = _branch(alert)
    path = root + '/git/ref/heads/' + branch
    query = root + '/pulls?state=all&head=' + quote(github.repository.split('/')[0] + ':' + branch, safe='')
    pulls = github.rest('GET', query + '&base=develop&per_page=100')
    if not isinstance(pulls, list) or len(pulls) > 1:
        raise PublicationError('Ambiguous publication history')
    if github.rest('GET', root + '/git/ref/heads/production')['object']['sha'] != base_sha:
        raise PublicationError('Production advanced since independent verification')

    parent = github.rest('GET', root + '/git/commits/' + base_sha)
    tree_sha = parent['tree']['sha']
    tree = github.rest('GET', root + '/git/trees/' + tree_sha + '?recursive=1')
    if tree.get('truncated') is not False:
        raise PublicationError('Cannot validate truncated production source tree')
    entries = {item['path']: item for item in tree['tree']}
    changes = []
    for item in files:
        name = item['path']
        parts = validate_path(name).parts
        for index in range(1, len(parts)):
            ancestor = entries.get('/'.join(parts[:index]))
            if ancestor is not None and ancestor.get('type') != 'tree':
                raise PublicationError('Unsafe patch ancestor')
        old = entries.get(name)
        if _is_test(name):
            if old is not None:
                raise PublicationError('Baseline tests are protected')
        elif old is None or old.get('type') != 'blob' or old.get('mode') != '100644':
            raise PublicationError('Fix must edit an existing regular source file')
        content = item['content'].encode()
        oid = hashlib.sha1(f'blob {len(content)}\0'.encode() + content).hexdigest()
        if old is not None and old['sha'] == oid:
            raise PublicationError('Patch contains unchanged file')
        changes.append({'path': name, 'mode': '100644', 'type': 'blob', 'content': item['content'], 'oid': oid})

    def existing_head(ref):
        sha = ref['object']['sha']
        if not SHA.fullmatch(sha):
            raise PublicationError('Invalid existing head')
        commit = github.rest('GET', root + '/commits/' + sha)
        if (not is_bot_commit(commit, github.bot_login)
                or [p['sha'] for p in commit['parents']] != [base_sha]):
            raise PublicationError('Existing branch does not match the verified bot publication')
        head_tree = github.rest('GET', root + '/git/trees/' + commit['commit']['tree']['sha'] + '?recursive=1')
        def blobs(items):
            return {x['path']: (x['type'], x['mode'], x['sha']) for x in items if x['type'] != 'tree'}
        expected = blobs(tree['tree'])
        expected.update({x['path']: ('blob', '100644', x['oid']) for x in changes})
        if head_tree.get('truncated') is not False or blobs(head_tree['tree']) != expected:
            raise PublicationError('Existing branch does not match the verified manifest')
        return sha

    ref = _get_optional(github, path)
    if ref is None and pulls:
        raise PublicationError('Existing PR lost its verified branch')
    if ref is not None:
        head = existing_head(ref)
    else:
        patch = [{key: x[key] for key in ('path', 'mode', 'type', 'content')} for x in changes]
        new_tree = github.rest('POST', root + '/git/trees', {'base_tree': tree_sha, 'tree': patch})['sha']
        head = github.rest('POST', root + '/git/commits', {
            'message': 'fix: Crashlytics ' + alert.issue_id + ' 오류 수정',
            'tree': new_tree, 'parents': [base_sha],
        })['sha']
        if not SHA.fullmatch(head):
            raise PublicationError('Invalid publisher commit')
        try:
            github.rest('POST', root + '/git/refs', {'ref': 'refs/heads/' + branch, 'sha': head})
        except Exception as error:
            if getattr(error, 'status', None) not in (409, 422):
                raise
            head = existing_head(github.rest('GET', path))

    if pulls:
        pull = pulls[0]
    else:
        if github.rest('GET', root + '/git/ref/heads/production')['object']['sha'] != base_sha:
            raise PublicationError('Production advanced before PR creation')
        try:
            pull = github.rest('POST', root + '/pulls', {
                'title': title, 'body': body, 'head': branch, 'base': 'develop',
                'draft': False, 'maintainer_can_modify': False,
            })
        except Exception as error:
            if getattr(error, 'status', None) not in (409, 422):
                raise
            raced = github.rest('GET', query + '&base=develop&per_page=100')
            if len(raced) != 1:
                raise
            pull = raced[0]
    return {'branch': branch, 'head_sha': head, 'base_sha': base_sha,
            'manifest_sha256': proof['manifestSha256'], 'pull_requests': {'develop': _pull(github, pull, branch, head)}}
