import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from crashfix.analysis import AnalysisError, analyze, validate_analysis, validate_proposal


SOURCE = 'app/src/main/java/example/Counter.kt'
TEST = 'app/src/test/java/example/CounterTest.kt'


def proposal():
    return {'title': 'Prevent invalid counter state', 'cause': 'A stale callback updates disposed state.', 'solution': 'Ignore callbacks after disposal.', 'uncertainties': ['Original callback ordering is unconfirmed.'], 'preserved_behaviors': ['Active callbacks retain their timing.'], 'regression_tests': [{'path': TEST, 'behavior': 'A disposed counter does not deliver callback state.'}], 'files': [{'path': SOURCE, 'content': 'class Counter { fun value() = 1 }\n'}, {'path': TEST, 'content': 'class CounterTest { @Test fun value() { assertEquals(1, Counter().value()) } }\n'}]}


class Sources:
    def __init__(self, root):
        self.production = root
        self.release = None
        for path, text in [(SOURCE, 'class Counter {}\n'), (TEST, 'class CounterTest {}\n'), ('CLAUDE.md', 'ViewModels call UseCases only.')]:
            p = root / path
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text)

    def trace(self, event):
        return {'source': SOURCE, 'mapping': 'unconfirmed'}

    def read(self, checkout, path, start=1, end=240):
        assert checkout == 'production'
        p = self.production / path
        if '..' in Path(path).parts or p.is_absolute() and not p.is_relative_to(self.production):
            raise ValueError()
        return p.read_text()

    def search(self, checkout, query):
        return [{'path': SOURCE, 'line': 1, 'text': 'class Counter {}'}]


class Response:
    def __init__(self, data):
        self.data = data

    def raise_for_status(self):
        pass

    def json(self):
        return self.data


class Session:
    def __init__(self, replies):
        self.replies = iter(replies)
        self.calls = []

    def post(self, url, **kwargs):
        self.calls.append((url, kwargs))
        return Response(next(self.replies))


def call(name, args, identifier):
    return {'type': 'function_call', 'name': name, 'arguments': json.dumps(args), 'call_id': identifier}


def inspection():
    return {'id': 'response-1', 'status': 'completed', 'output': [call('read_file', {'checkout': 'production', 'path': p, 'start': 1, 'end': 240}, str(n)) for n, p in enumerate((SOURCE, TEST))]}


def answer(value=None):
    return {'id': 'response-2', 'status': 'completed', 'output': [{'type': 'message', 'content': [{'type': 'output_text', 'text': json.dumps(value or proposal())}]}]}


@pytest.fixture
def alert():
    return SimpleNamespace(to_json=lambda: json.dumps({'issue_id': 'issue', 'app_id': 'app'}))


def test_one_tool_loop_carries_full_evidence_and_guidance(tmp_path, alert):
    sources = Sources(tmp_path)
    session = Session([inspection(), answer()])
    event = {'breadcrumbs': [{'name': 'screen'}], 'exceptions': [{'frames': [{'symbol': 'callback'}]}], 'logs': ['message']}
    result = analyze(session, 'private-key', 'model', alert, event, sources)
    assert result == proposal()
    first = session.calls[0][1]['json']
    evidence = json.loads(first['input'][0]['content'])
    assert evidence['event'] == event
    assert evidence['guidance'][0]['text'] == 'ViewModels call UseCases only.'
    second = session.calls[1][1]['json']
    assert 'previous_response_id' not in second
    assert second['store'] is False
    assert any(x.get('type') == 'function_call' for x in second['input'])
    assert all(x['type'] == 'function_call_output' for x in second['input'][-2:])
    assert 'private-key' not in json.dumps(first)


@pytest.mark.parametrize('path', ['../app/src/main/X.kt', '/src/main/X.kt', 'app/src/main/../X.kt', '.github/workflows/X.kt', 'app/src/main/X.py', 'app\\src\\X.kt'])
def test_invalid_patch_paths_rejected(path):
    value = proposal()
    value['files'][0]['path'] = path
    with pytest.raises(AnalysisError):
        validate_proposal(value)


def test_requires_changed_original_source_and_test(tmp_path):
    Sources(tmp_path)
    value = proposal()
    value['files'][0]['content'] = 'class Counter {}\n'
    with pytest.raises(AnalysisError, match='Unchanged'):
        validate_proposal(value, tmp_path)
    value = proposal()
    value['files'][0]['path'] = 'app/src/main/java/New.kt'
    with pytest.raises(AnalysisError, match='existing'):
        validate_proposal(value, tmp_path)
    value = proposal()
    value['files'] = value['files'][:1]
    with pytest.raises(AnalysisError):
        validate_proposal(value, tmp_path)


def test_rejects_symlink_patch(tmp_path):
    Sources(tmp_path)
    path = tmp_path / SOURCE
    path.unlink()
    path.symlink_to(tmp_path / TEST)
    with pytest.raises(AnalysisError, match='Symlink'):
        validate_proposal(proposal(), tmp_path)


def test_concrete_patch_is_not_held_for_extra_tool_or_approval_calls(tmp_path, alert):
    result = analyze(Session([answer()]), 'key', 'model', alert, {}, Sources(tmp_path))
    assert result["files"] == proposal()["files"]
    assert result["regression_tests"] == proposal()["regression_tests"]


def test_transport_failure_does_not_retry_or_leak_credentials(tmp_path, alert):
    class Broken:
        calls = 0
        def post(self, *args, **kwargs):
            self.calls += 1
            raise RuntimeError('Bearer secret-value')
    session = Broken()
    with pytest.raises(AnalysisError) as error:
        analyze(session, 'secret-value', 'model', alert, {}, Sources(tmp_path))
    assert session.calls == 1
    assert 'secret-value' not in str(error.value)


def test_tool_rounds_are_bounded(tmp_path, alert, monkeypatch):
    import crashfix.analysis as module
    monkeypatch.setattr(module, 'MAX_ROUNDS', 2)
    session = Session([inspection(), inspection()])
    with pytest.raises(AnalysisError, match='round budget'):
        analyze(session, 'key', 'model', alert, {}, Sources(tmp_path))
    assert len(session.calls) == 2


def test_untrusted_endpoint_rejected_before_sending_key(tmp_path, alert):
    session = Session([])
    with pytest.raises(AnalysisError, match='endpoint'):
        analyze(session, 'key', 'model', alert, {}, Sources(tmp_path), endpoint='https://other.invalid')
    assert not session.calls


def test_list_files_uses_repository_api(tmp_path, alert):
    sources = Sources(tmp_path)
    sources.list_files = lambda checkout: [SOURCE, TEST]
    listing = {'id': 'listing', 'status': 'completed', 'output': [call('list_files', {'checkout': 'production'}, 'list')]}
    session = Session([listing, inspection(), answer()])
    assert analyze(session, 'key', 'model', alert, {}, sources) == proposal()
    tool = next(t for t in session.calls[0][1]['json']['tools'] if t['name'] == 'list_files')
    assert tool['parameters']['required'] == ['checkout']
    continuation = session.calls[1][1]['json']['input']
    assert json.loads(continuation[-1]['output']) == [SOURCE, TEST]


def test_test_package_does_not_bypass_production_file_scope(tmp_path):
    Sources(tmp_path)
    value = proposal()
    value['files'][1]['path'] = 'app/src/main/java/tests/NewTest.kt'
    value['regression_tests'][0]['path'] = value['files'][1]['path']
    with pytest.raises(AnalysisError, match='existing'):
        validate_proposal(value, tmp_path)


def test_malformed_arrays_fail_explicitly():
    value = proposal()
    value['files'] = 'not an array'
    with pytest.raises(AnalysisError, match='arrays'):
        validate_proposal(value)


@pytest.mark.parametrize(('field', 'invalid'), [
    ('files', []),
    ('files', 'not an array'),
    ('files', [{'path': '../app/src/main/Counter.kt', 'content': 'class Counter {}'}]),
    ('regression_tests', []),
    ('regression_tests', [{'path': TEST, 'behavior': ''}]),
    ('preserved_behaviors', []),
])
def test_completed_analysis_survives_invalid_patch_without_second_generation(tmp_path, alert, field, invalid):
    value = proposal()
    value[field] = invalid
    session = Session([inspection(), answer(value)])
    result = analyze(session, 'key', 'model', alert, {}, Sources(tmp_path))
    assert result == value
    assert result['cause'] == proposal()['cause']
    assert validate_analysis(result) is result
    with pytest.raises(AnalysisError):
        validate_proposal(result, tmp_path)
    assert len(session.calls) == 2


@pytest.mark.parametrize(('field', 'invalid'), [
    ('cause', ''),
    ('cause', None),
    ('cause', {'unsupported': 'report'}),
    ('title', 42),
    ('solution', ' '),
    ('uncertainties', 'unknown'),
    ('uncertainties', [None]),
    ('preserved_behaviors', False),
])
def test_malformed_cause_report_rejected_before_returning_draft(tmp_path, alert, field, invalid):
    value = proposal()
    value[field] = invalid
    session = Session([answer(value)])
    with pytest.raises(AnalysisError):
        analyze(session, 'key', 'model', alert, {}, Sources(tmp_path))
    assert len(session.calls) == 1


@pytest.mark.parametrize('value', [None, [], {}, {'cause': 'unsupported report'}])
def test_analysis_requires_complete_report_structure(value):
    with pytest.raises(AnalysisError, match='fields'):
        validate_analysis(value)


def test_output_budget_fails_without_retry(tmp_path, alert, monkeypatch):
    import crashfix.analysis as module
    monkeypatch.setattr(module, 'MAX_OUTPUT', 1)
    session = Session([inspection()])
    with pytest.raises(AnalysisError, match='budget'):
        analyze(session, 'key', 'model', alert, {}, Sources(tmp_path))
    assert len(session.calls) == 1
