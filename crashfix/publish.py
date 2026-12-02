"""Analyzed cause issues and ordinary paired PRs, with durable recovery."""
import hashlib
import json
import re
from urllib.parse import quote

from .analysis import _is_test, validate_analysis, validate_proposal, validate_path

MARKER = 'Crashfix-Publication-v1: '
CURRENT_MARKER = 'Crashfix-Publication-v2: '
TARGETS = ('production', 'develop')
ANALYSIS_START = '<!-- Crashfix-Cause-Analysis:start -->'
ANALYSIS_END = '<!-- Crashfix-Cause-Analysis:end -->'
ISSUE_PREFIX = '<!-- Crashfix-Cause-Issue-v1:'
FIREBASE_URL = re.compile(r'https://console\.firebase\.google\.com/project/[A-Za-z0-9-]+/crashlytics/app/android:[A-Za-z0-9_.]+/issues/[A-Za-z0-9_-]+')
MAX_ISSUE_PAGES = 10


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


def _find_issue(github, alert, crashlytics_url):
    matches = []
    marker = issue_marker(alert)
    for page in range(1, MAX_ISSUE_PAGES + 1):
        records = github.rest('GET', _base(github) + f'/issues?state=all&creator={quote(github.bot_login, safe="")}&per_page=100&page={page}')
        if not isinstance(records, list) or len(records) > 100:
            raise PublicationError('Invalid repository issue listing')
        for record in records:
            if 'pull_request' in record or record.get('user', {}).get('login') != github.bot_login:
                continue
            body = record.get('body') or ''
            if not isinstance(body, str):
                continue
            if marker not in body and not _legacy_matches(alert, body, crashlytics_url):
                continue
            descriptor = {'number': record.get('number'), 'url': record.get('html_url')}
            matches.append(_issue_record(github, alert, descriptor, record, crashlytics_url=crashlytics_url))
        if len(records) < 100:
            break
    else:
        raise PublicationError('Repository issue pagination limit reached; refusing duplicate issue')
    if len(matches) > 1:
        raise PublicationError('Ambiguous existing cause issues')
    return matches[0] if matches else None


def _managed_body(existing, analysis):
    starts, ends = existing.count(ANALYSIS_START), existing.count(ANALYSIS_END)
    if starts == ends == 0:
        # A pre-existing bot marker outside our block must remain untouched.
        if ISSUE_PREFIX in existing:
            analysis = re.sub(r'<!-- Crashfix-Cause-Issue-v1:[0-9a-f]{64} -->\n', '', analysis)
        return existing + ('\n\n' if existing else '') + ANALYSIS_START + '\n' + analysis + '\n' + ANALYSIS_END
    if starts != 1 or ends != 1 or existing.index(ANALYSIS_END) < existing.index(ANALYSIS_START):
        raise PublicationError('Ambiguous managed cause analysis block')
    start = existing.index(ANALYSIS_START) + len(ANALYSIS_START)
    end = existing.index(ANALYSIS_END)
    previous = existing[start:end].strip('\n')
    links = '\n\n## 관련 PR\n'
    if links in previous and links not in analysis:
        analysis += links + previous.split(links, 1)[1]
    return existing[:start] + '\n' + analysis + '\n' + existing[end:]


def _issue_context(alert, run_url, crashlytics_url):
    version = _public(getattr(alert, 'app_version', '미상')).replace('\n', ' ').replace('\r', ' ')
    return ('\n\n## 네이티브 이슈와 관찰 버전\nFirebase app ID: `' + alert.app_id
            + '`\n\nNative issue ID: `' + alert.issue_id + '`\n\n관찰된 앱 버전: ' + version
            + '\n\n[Crashlytics 이슈](' + _crash_url(alert, crashlytics_url)
            + ') · [실행 기록](' + _run_url(run_url) + ')')


def _publish_issue_text(github, alert, title, analysis, crashlytics_url):
    existing = _find_issue(github, alert, crashlytics_url)
    body = _managed_body(existing.get('body') or '' if existing else '', analysis)
    _native_body(alert, body, crashlytics_url)
    if len(body) > 60_000:
        raise PublicationError('Cause analysis exceeds GitHub body limit')
    if existing is None:
        record = github.rest('POST', _base(github) + '/issues', {'title': title, 'body': body, 'labels': ['bug']})
    else:
        record = existing
        if body != (existing.get('body') or ''):
            record = github.rest('PATCH', _base(github) + '/issues/' + str(existing['number']), {'body': body})
    descriptor = {'number': record.get('number'), 'url': record.get('html_url')}
    _issue_record(github, alert, descriptor, record, crashlytics_url=crashlytics_url)
    labels = {x.get('name') if isinstance(x, dict) else x for x in record.get('labels', [])}
    if 'bug' not in labels:
        github.rest('POST', _base(github) + '/issues/' + str(record['number']) + '/labels', {'labels': ['bug']})
    return descriptor


def publish_issue(github, alert, proposal, run_url, *, crashlytics_url):
    """Publish completed analysis independently of the untrusted patch draft."""
    validate_analysis(proposal)
    crashlytics_url = _crash_url(alert, crashlytics_url)
    title = _public(proposal['title']).replace('\n', ' ').replace('\r', ' ')[:200]
    bullets = lambda items: '\n'.join('- ' + _public(x) for x in items)
    analysis = (issue_marker(alert) + '\n\n## 분석된 원인과 소스 근거\n' + _public(proposal['cause'])
                + '\n\n## 관찰된 현상과 미확인 조건\nCrashlytics에서 이 네이티브 이슈의 발생이 관찰되었습니다. 소스 분석과 원래 발생 조건의 재현은 별개입니다.\n'
                + (bullets(proposal['uncertainties']) if proposal['uncertainties'] else '- 추가 불확실성이 분석에 기재되지 않았습니다. 원래 발생 조건의 재현을 확인한 것은 아닙니다.')
                + '\n\n## 해결 방향\n' + _public(proposal['solution'])
                + '\n\n## 보존하는 동작\n'
                + (bullets(proposal['preserved_behaviors']) if proposal['preserved_behaviors'] else '- 보존할 동작의 계약이 아직 분석에 기재되지 않았습니다. 패치 게시 전에 구체화해야 합니다.')
                + '\n\n패치 파일, 회귀 테스트, AVD 재현 및 CI의 검증 완료를 의미하지 않습니다. 해당 결과와 독립적으로 원인 분석을 게시합니다.'
                + _issue_context(alert, run_url, crashlytics_url))
    return _publish_issue_text(github, alert, title, analysis, crashlytics_url)


def _related_issue(issue):
    return '\n\n관련 원인 이슈: [#' + str(issue['number']) + '](' + issue['url'] + ')'


def _text(alert, proposal, run_url, crashlytics_url, issue):
    title = _public(proposal['title']).replace('\n', ' ').replace('\r', ' ')[:200]
    crash = _crash_url(alert, crashlytics_url)
    bullets = lambda items: '\n'.join('- ' + _public(x) for x in items)
    body = ('## 원인과 해결\n' + _public(proposal['cause']) + '\n\n' + _public(proposal['solution'])
            + '\n\n## 관찰된 현상과 미확인 조건\nCrashlytics에서 이 이슈의 발생이 관찰되었습니다. 원래 발생 조건의 재현 및 인과관계 확정 여부는 아래 불확실성에 명시합니다.\n'
            + (bullets(proposal['uncertainties']) if proposal['uncertainties'] else '- 추가 불확실성이 제안에 기재되지 않았습니다. 원래 발생 조건의 재현을 확인한 것은 아닙니다.')
            + '\n\n## 보존하는 동작\n' + bullets(proposal['preserved_behaviors'])
            + '\n\n## 회귀 테스트\n' + bullets(f"`{x['path']}`: {x['behavior']}" for x in proposal['regression_tests'])
            + '\n\n기존 App CI 및 제안된 회귀 테스트의 실행 결과는 아직 관찰하지 않았습니다. PR의 기존 CI에서 확인해야 합니다. CI 완료를 기다리지 않고 일반 PR로 게시하며 자동 병합을 요청하지 않습니다.'
            + '\n\n[실행 기록](' + _run_url(run_url) + ') · [Crashlytics 이슈](' + crash + ')' + _related_issue(issue))
    if len(body) > 60_000:
        raise PublicationError('Publication explanation exceeds GitHub body limit')
    return _without_closing_commands(title), _without_closing_commands(body)


def _finish(github, alert, branch, sha, metadata):
    base = _base(github)
    owner = github.repository.split('/')[0]
    result = {}
    for target in TARGETS:
        query = f'?state=all&head={quote(owner + ":" + branch, safe="")}&base={target}&per_page=100'
        prs = github.rest('GET', base + '/pulls' + query)
        if len(prs) >= 100:
            raise PublicationError('Ambiguous paginated publication PR history')
        matching = [p for p in prs if p.get('head', {}).get('ref') == branch and p.get('base', {}).get('ref') == target and p.get('head', {}).get('repo', {}).get('full_name') == github.repository]
        if matching:
            if len(matching) != 1:
                raise PublicationError('Ambiguous existing publication PRs')
            pr = matching[0]
            if pr.get('head', {}).get('sha') != sha or pr.get('user', {}).get('login') != github.bot_login:
                raise PublicationError('Existing PR is not the recorded bot publication')
        else:
            pr = github.rest('POST', base + '/pulls', {'title': metadata['title'], 'body': metadata['body'], 'head': branch, 'base': target, 'draft': False, 'maintainer_can_modify': False})
        result[target] = _descriptor(github, {'number': pr['number'], 'url': pr['html_url']}, 'pull')
    return {'branch': branch, 'head_sha': sha, 'issue': metadata['issue'], 'pull_requests': result}


def _read_publication(github, alert):
    branch = _branch(alert)
    base = _base(github)
    ref = _get_optional(github, base + '/git/ref/heads/' + branch)
    if ref is None:
        return None
    sha = ref['object']['sha']
    commit = github.rest('GET', base + '/commits/' + sha)
    if (commit.get('author') or {}).get('login') != github.bot_login or (commit.get('committer') or {}).get('login') != github.bot_login:
        raise PublicationError('Publication branch is not bot-owned; refusing overwrite')
    lines = commit.get('commit', {}).get('message', '').splitlines()
    records = [(prefix, x[len(prefix):]) for x in lines for prefix in (MARKER, CURRENT_MARKER) if x.startswith(prefix)]
    try:
        if len(records) != 1:
            raise ValueError()
        prefix, payload = records[0]
        metadata = json.loads(payload)
        fields = {'identity', 'title', 'body', 'production_sha'}
        if prefix == CURRENT_MARKER:
            fields.add('issue')
        if set(metadata) != fields or metadata['identity'] != alert.identity:
            raise ValueError()
        if not all(isinstance(metadata[k], str) and metadata[k] for k in fields - {'issue'}):
            raise ValueError()
        if not re.fullmatch(r'[0-9a-f]{40}', metadata['production_sha']):
            raise ValueError()
        if [p['sha'] for p in commit['parents']] != [metadata['production_sha']]:
            raise ValueError()
        if _public(metadata['title']) != metadata['title'] or _public(metadata['body']) != metadata['body']:
            raise ValueError()
        if prefix == CURRENT_MARKER:
            _descriptor(github, metadata['issue'], 'issues')
            if _related_issue(metadata['issue']) not in metadata['body']:
                raise ValueError()
    except (ValueError, TypeError, KeyError):
        raise PublicationError('Publication branch has invalid recovery metadata') from None
    return branch, sha, metadata, prefix == MARKER


def _link_issue_prs(github, alert, issue, pull_requests):
    record = validate_issue(github, alert, issue)
    body = record['body']
    if body.count(ANALYSIS_START) != 1 or body.count(ANALYSIS_END) != 1:
        raise PublicationError('Missing managed cause analysis block for recovered PR links')
    start = body.index(ANALYSIS_START) + len(ANALYSIS_START)
    end = body.index(ANALYSIS_END)
    analysis = body[start:end].strip('\n').split('\n\n## 관련 PR\n', 1)[0]
    analysis += '\n\n## 관련 PR\n' + '\n'.join(
        '- ' + target + ': [#' + str(pr['number']) + '](' + pr['url'] + ')' for target, pr in pull_requests.items())
    updated = body[:start] + '\n' + analysis + '\n' + body[end:]
    if len(updated) > 60_000:
        raise PublicationError('Recovered cause issue exceeds GitHub body limit')
    if updated != body:
        github.rest('PATCH', _base(github) + '/issues/' + str(issue['number']), {'body': updated})


def _resume(github, alert, run_url, record, expected_issue=None):
    branch, sha, metadata, legacy = record
    if legacy:
        # Read the actual stored analysis, not an invented proposal or a new
        # paid model round. The existing commit and PR bodies stay immutable.
        urls = _firebase_urls(metadata['body'])
        if len(urls) != 1:
            raise PublicationError('Persisted analysis has no unambiguous Firebase issue URL')
        crash = _crash_url(alert, next(iter(urls)))
        analysis = issue_marker(alert) + '\n\n' + metadata['body'] + _issue_context(alert, run_url, crash)
        issue = _publish_issue_text(github, alert, metadata['title'], analysis, crash)
        metadata = dict(metadata, issue=issue, body=metadata['body'] + _related_issue(issue))
    else:
        issue = metadata['issue']
    validate_issue(github, alert, issue)
    if expected_issue is not None and issue != expected_issue:
        raise PublicationError('Publication records a different cause issue')
    result = _finish(github, alert, branch, sha, metadata)
    if legacy:
        _link_issue_prs(github, alert, issue, result['pull_requests'])
    return result


def resume_publication(github, alert, run_url):
    _run_url(run_url)
    record = _read_publication(github, alert)
    return None if record is None else _resume(github, alert, run_url, record)


def publish(github, alert, proposal, production_sha, run_url, *, crashlytics_url, issue):
    validated = validate_issue(github, alert, issue)
    _issue_record(github, alert, issue, validated, crashlytics_url=_crash_url(alert, crashlytics_url))
    _run_url(run_url)
    record = _read_publication(github, alert)
    if record is not None:
        return _resume(github, alert, run_url, record, expected_issue=issue)
    validate_proposal(proposal)
    if not re.fullmatch(r'[0-9a-f]{40}', production_sha):
        raise PublicationError('Invalid production parent SHA')
    title, body = _text(alert, proposal, run_url, crashlytics_url, issue)
    base = _base(github)
    parent = github.rest('GET', base + '/git/commits/' + production_sha)
    tree_sha = parent['tree']['sha']
    tree = github.rest('GET', base + '/git/trees/' + tree_sha + '?recursive=1')
    if tree.get('truncated'):
        raise PublicationError('Cannot validate truncated production source tree')
    entries = {x['path']: x for x in tree['tree']}
    changes = []
    for item in proposal['files']:
        path = item['path']
        parts = validate_path(path).parts
        for n in range(1, len(parts)):
            ancestor = entries.get('/'.join(parts[:n]))
            if ancestor and ancestor.get('type') != 'tree':
                raise PublicationError('Unsafe patch ancestor')
        old = entries.get(path)
        is_test = _is_test(path)
        if old is None and not is_test:
            raise PublicationError('Production file does not exist')
        if old and (old.get('type') != 'blob' or old.get('mode') not in ('100644', '100755')):
            raise PublicationError('Unsafe patch target')
        content = item['content'].encode()
        digest = hashlib.sha1(b'blob ' + str(len(content)).encode() + b'\0' + content).hexdigest()
        if old and old['sha'] == digest:
            raise PublicationError('Patch contains unchanged file')
        changes.append({'path': path, 'mode': old['mode'] if old else '100644', 'type': 'blob', 'content': item['content']})
    # Validate every target before the first Git data write; the tree is one atomic patch.
    newtree = github.rest('POST', base + '/git/trees', {'base_tree': tree_sha, 'tree': changes})
    metadata = {'identity': alert.identity, 'title': title, 'body': body, 'production_sha': production_sha, 'issue': dict(issue)}
    message = title + '\n\n' + CURRENT_MARKER + json.dumps(metadata, ensure_ascii=False, separators=(',', ':'))
    commit = github.rest('POST', base + '/git/commits', {'message': message, 'tree': newtree['sha'], 'parents': [production_sha]})
    branch = _branch(alert)
    # Never force-update an existing branch, including races with another invocation.
    github.rest('POST', base + '/git/refs', {'ref': 'refs/heads/' + branch, 'sha': commit['sha']})
    return _finish(github, alert, branch, commit['sha'], metadata)
