"""Immediate ordinary PR publication, with durable commit-based recovery."""
import hashlib
import json
import re
from urllib.parse import quote

from .analysis import _is_test, validate_proposal, validate_path

MARKER = 'Crashfix-Publication-v1: '
TARGETS = ('production', 'develop')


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


def _run_url(url):
    # Do not publish credential-bearing URLs or query strings.
    if not isinstance(url, str) or not re.fullmatch(r'https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/actions/runs/[0-9]+', url):
        raise PublicationError('Invalid Actions run URL')
    return url


def _text(alert, proposal, run_url, crashlytics_url):
    title = _public(proposal['title']).replace('\n', ' ').replace('\r', ' ')[:200]
    if not isinstance(crashlytics_url, str) or not re.fullmatch(r'https://console\.firebase\.google\.com/project/[A-Za-z0-9-]+/crashlytics/app/android:[A-Za-z0-9_.]+/issues/[A-Za-z0-9_-]+', crashlytics_url) or not crashlytics_url.endswith('/issues/' + quote(alert.issue_id, safe='')):
        raise PublicationError('Invalid authoritative Crashlytics issue URL')
    crash = crashlytics_url
    bullets = lambda items: '\n'.join('- ' + _public(x) for x in items)
    body = ('## 원인과 해결\n' + _public(proposal['cause']) + '\n\n' + _public(proposal['solution'])
            + '\n\n## 관찰된 현상과 미확인 조건\nCrashlytics에서 이 이슈의 발생이 관찰되었습니다. 원래 발생 조건의 재현 및 인과관계 확정 여부는 아래 불확실성에 명시합니다.\n'
            + (bullets(proposal['uncertainties']) if proposal['uncertainties'] else '- 추가 불확실성이 제안에 기재되지 않았습니다. 원래 발생 조건의 재현을 확인한 것은 아닙니다.')
            + '\n\n## 보존하는 동작\n' + bullets(proposal['preserved_behaviors'])
            + '\n\n## 회귀 테스트\n' + bullets(f"`{x['path']}`: {x['behavior']}" for x in proposal['regression_tests'])
            + '\n\n기존 App CI 및 제안된 회귀 테스트의 실행 결과는 아직 관찰하지 않았습니다. PR의 기존 CI에서 확인해야 합니다. CI 완료를 기다리지 않고 일반 PR로 게시하며 자동 병합을 요청하지 않습니다.'
            + '\n\n[실행 기록](' + _run_url(run_url) + ') · [Crashlytics 이슈](' + crash + ')')
    if len(body) > 60_000:
        raise PublicationError('Publication explanation exceeds GitHub body limit')
    return title, body


def _metadata(alert, title, body, production_sha):
    return {'identity': alert.identity, 'title': title, 'body': body, 'production_sha': production_sha}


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
        result[target] = {'number': pr['number'], 'url': pr['html_url']}
    return {'branch': branch, 'head_sha': sha, 'pull_requests': result}


def resume_publication(github, alert, run_url):
    _run_url(run_url)
    branch = _branch(alert)
    base = _base(github)
    ref = _get_optional(github, base + '/git/ref/heads/' + branch)
    if ref is None:
        return None
    sha = ref['object']['sha']
    commit = github.rest('GET', base + '/commits/' + sha)
    if (commit.get('author') or {}).get('login') != github.bot_login or (commit.get('committer') or {}).get('login') != github.bot_login:
        raise PublicationError('Publication branch is not bot-owned; refusing overwrite')
    message = commit.get('commit', {}).get('message', '')
    lines = message.splitlines()
    records = [x[len(MARKER):] for x in lines if x.startswith(MARKER)]
    try:
        if len(records) != 1:
            raise ValueError()
        metadata = json.loads(records[0])
        if set(metadata) != {'identity', 'title', 'body', 'production_sha'} or metadata['identity'] != alert.identity:
            raise ValueError()
        if not all(isinstance(v, str) and v for v in metadata.values()):
            raise ValueError()
        if [p['sha'] for p in commit['parents']] != [metadata['production_sha']]:
            raise ValueError()
        if _public(metadata['title']) != metadata['title'] or _public(metadata['body']) != metadata['body']:
            raise ValueError()
    except (ValueError, TypeError, KeyError):
        raise PublicationError('Publication branch has invalid recovery metadata') from None
    return _finish(github, alert, branch, sha, metadata)


def publish(github, alert, proposal, production_sha, run_url, *, crashlytics_url):
    recovered = resume_publication(github, alert, run_url)
    if recovered is not None:
        return recovered
    validate_proposal(proposal)
    if not re.fullmatch(r'[0-9a-f]{40}', production_sha):
        raise PublicationError('Invalid production parent SHA')
    title, body = _text(alert, proposal, run_url, crashlytics_url)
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
    metadata = _metadata(alert, title, body, production_sha)
    message = title + '\n\n' + MARKER + json.dumps(metadata, ensure_ascii=False, separators=(',', ':'))
    commit = github.rest('POST', base + '/git/commits', {'message': message, 'tree': newtree['sha'], 'parents': [production_sha]})
    branch = _branch(alert)
    # Never force-update an existing branch, including races with another invocation.
    github.rest('POST', base + '/git/refs', {'ref': 'refs/heads/' + branch, 'sha': commit['sha']})
    return _finish(github, alert, branch, commit['sha'], metadata)
