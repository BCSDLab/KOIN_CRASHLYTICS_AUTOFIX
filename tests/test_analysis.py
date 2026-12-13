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


def usage(input_tokens=100, output_tokens=20, cached_tokens=0, reasoning_tokens=0):
    return {'input_tokens': input_tokens, 'output_tokens': output_tokens,
            'total_tokens': input_tokens + output_tokens,
            'input_tokens_details': {'cached_tokens': cached_tokens},
            'output_tokens_details': {'reasoning_tokens': reasoning_tokens}}


def inspection():
    return {'id': 'response-1', 'status': 'completed', 'usage': usage(), 'output': [call('read_file', {'checkout': 'production', 'path': p, 'start': 1, 'end': 240}, str(n)) for n, p in enumerate((SOURCE, TEST))]}


def answer(value=None):
    return {'id': 'response-2', 'status': 'completed', 'usage': usage(), 'output': [{'type': 'message', 'content': [{'type': 'output_text', 'text': json.dumps(value or proposal())}]}]}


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
    with pytest.raises(AnalysisError, match='requested tools in the final analysis round'):
        analyze(session, 'key', 'model', alert, {}, Sources(tmp_path))
    assert len(session.calls) == 2
    assert session.calls[-1][1]['json']['tool_choice'] == 'none'


def test_untrusted_endpoint_rejected_before_sending_key(tmp_path, alert):
    session = Session([])
    with pytest.raises(AnalysisError, match='endpoint'):
        analyze(session, 'key', 'model', alert, {}, Sources(tmp_path), endpoint='https://other.invalid')
    assert not session.calls


def test_list_files_uses_repository_api(tmp_path, alert):
    sources = Sources(tmp_path)
    sources.list_files = lambda checkout: [SOURCE, TEST]
    listing = {'id': 'listing', 'status': 'completed', 'usage': usage(), 'output': [call('list_files', {'checkout': 'production'}, 'list')]}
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
    monkeypatch.setattr(module, 'MAX_OUTPUT_TOKENS', 1)
    session = Session([inspection()])
    with pytest.raises(AnalysisError, match='budget'):
        analyze(session, 'key', 'model', alert, {}, Sources(tmp_path))
    assert len(session.calls) == 1


def test_many_source_rounds_with_opaque_reasoning_use_reported_tokens(tmp_path, alert):
    rounds = []
    for index in range(6):
        response = inspection()
        response['usage'] = usage(cached_tokens=90, reasoning_tokens=10)
        response['output'].insert(0, {'type': 'reasoning', 'id': f'reason-{index}',
                                      'summary': [], 'encrypted_content': str(index) * 100_000})
        rounds.append(response)
    session = Session([*rounds, answer()])
    event = {'logs': ['完整 evidence ' * 4000]}
    assert analyze(session, 'key', 'model', alert, event, Sources(tmp_path)) == proposal()
    assert len(session.calls) == 7
    for index, (_, request) in enumerate(session.calls):
        body = request['json']
        assert json.loads(body['input'][0]['content'])['event'] == event
        assert body['store'] is False
        assert body['include'] == ['reasoning.encrypted_content']
        assert 'previous_response_id' not in body
        reasoning = [item for item in body['input'] if item.get('type') == 'reasoning']
        assert reasoning == [response['output'][0] for response in rounds[:index]]
        assert len([item for item in body['input'] if item.get('type') == 'function_call_output']) == index * 2
        assert 'tool_choice' not in body


def test_large_source_investigation_finishes_before_input_budget_exhaustion(tmp_path, alert):
    sources = Sources(tmp_path)
    event = {'breadcrumbs': [{'name': 'restaurant'}], 'exceptions': [{'frames': [{'symbol': 'Counter.value'}]}]}
    paths = [f'app/src/main/java/example/feature{index}/Counter.kt' for index in range(500)]
    sources.list_files = lambda checkout: paths
    requests = 0
    charged_input = 0

    class MeteredSession:
        def post(self, url, **kwargs):
            nonlocal requests, charged_input
            requests += 1
            body = kwargs['json']
            inputs = body['input']
            outputs = [item for item in inputs if item.get('type') == 'function_call_output']
            input_tokens = 35_000 + sum(len(item['output'].encode()) // 3 for item in outputs)
            charged_input += input_tokens
            assert charged_input < 250_000
            if body.get('tool_choice') == 'none':
                listing = json.loads(outputs[0]['output'])
                assert listing['truncated'] is True
                assert listing['results'] == paths[:len(listing['results'])]
                assert 0 < len(listing['results']) < len(paths)
                assert json.loads(inputs[0]['content'])['event'] == event
                assert any('class Counter {}' in item['output'] for item in outputs[1:])
                response = answer()
            elif requests == 1:
                response = {'output': [call('list_files', {'checkout': 'production'}, 'list')]}
            else:
                response = {'output': [call('read_file', {
                    'checkout': 'production', 'path': SOURCE, 'start': 1, 'end': 20,
                }, f'read-{requests}')]}
            response['usage'] = usage(input_tokens=input_tokens, cached_tokens=input_tokens - 100)
            return Response(response)

    assert analyze(MeteredSession(), 'key', 'model', alert, event, sources) == proposal()
    assert requests >= 3


def test_exhausted_input_budget_including_cached_tokens_stops_next_call(tmp_path, alert, monkeypatch):
    import crashfix.analysis as module
    monkeypatch.setattr(module, 'MAX_INPUT_TOKENS', 100)
    response = inspection()
    response['usage'] = usage(cached_tokens=100)
    session = Session([response])
    with pytest.raises(AnalysisError, match='token budget exhausted'):
        analyze(session, 'private-key', 'model', alert, {}, Sources(tmp_path))
    assert len(session.calls) == 1


def test_exhausted_cumulative_output_budget_stops_next_call(tmp_path, alert, monkeypatch):
    import crashfix.analysis as module
    monkeypatch.setattr(module, 'MAX_OUTPUT_TOKENS', 40)
    responses = [inspection(), inspection()]
    for response in responses:
        response['usage'] = usage(reasoning_tokens=20)
    session = Session(responses)
    with pytest.raises(AnalysisError, match='token budget exhausted'):
        analyze(session, 'private-key', 'model', alert, {}, Sources(tmp_path))
    assert len(session.calls) == 2


def test_tool_limit_preserves_collected_source_for_final_analysis(tmp_path, alert, monkeypatch):
    import crashfix.analysis as module
    monkeypatch.setattr(module, 'MAX_TOOLS', 1)
    sources = Sources(tmp_path)
    (tmp_path / TEST).unlink()
    session = Session([inspection(), answer()])
    assert analyze(session, 'key', 'model', alert, {}, sources) == proposal()
    body = session.calls[-1][1]['json']
    assert body['tool_choice'] == 'none'
    assert 'class Counter {}' in json.loads(body['input'][-2]['output'])['file']
    assert 'Tool budget' in json.loads(body['input'][-1]['output'])['error']


def test_remaining_output_tokens_cap_next_request(tmp_path, alert, monkeypatch):
    import crashfix.analysis as module
    monkeypatch.setattr(module, 'MAX_OUTPUT_TOKENS', 50)
    session = Session([inspection(), answer()])
    assert analyze(session, 'key', 'model', alert, {}, Sources(tmp_path)) == proposal()
    assert [request['json']['max_output_tokens'] for _, request in session.calls] == [50, 30]


@pytest.mark.parametrize('reported', [
    None, {}, usage(input_tokens=True), usage(input_tokens=-1),
    {**usage(), 'input_tokens': '100'},
    {**usage(), 'total_tokens': 121},
    {**usage(), 'input_tokens_details': None},
    {**usage(), 'input_tokens_details': {}},
    usage(cached_tokens=101), usage(cached_tokens=True),
    {**usage(), 'output_tokens_details': {}},
    usage(reasoning_tokens=21), usage(reasoning_tokens=-1),
])
def test_invalid_or_missing_usage_fails_closed_without_retry(tmp_path, alert, reported):
    response = answer()
    response['usage'] = reported
    session = Session([response])
    with pytest.raises(AnalysisError, match='Malformed Responses usage'):
        analyze(session, 'private-key', 'model', alert, {}, Sources(tmp_path))
    assert len(session.calls) == 1


def test_request_wire_bound_rejects_before_sending_evidence(tmp_path, alert):
    session = Session([])
    with pytest.raises(AnalysisError, match='request wire size'):
        analyze(session, 'private-key', 'model', alert, {'logs': ['x' * 1_000_001]}, Sources(tmp_path))
    assert not session.calls


def test_response_wire_bound_is_independent_of_small_usage(tmp_path, alert):
    response = inspection()
    response['output'].insert(0, {'type': 'reasoning', 'encrypted_content': 'private-evidence' * 20_000})
    session = Session([response])
    with pytest.raises(AnalysisError, match='response wire size') as error:
        analyze(session, 'private-key', 'model', alert, {}, Sources(tmp_path))
    assert len(session.calls) == 1
    assert 'private-evidence' not in str(error.value)
    assert 'private-key' not in str(error.value)


def test_completed_paid_analysis_is_not_discarded_at_input_budget_boundary(tmp_path, alert, monkeypatch):
    import crashfix.analysis as module

    monkeypatch.setattr(module, "MAX_INPUT_TOKENS", 150)
    session = Session([inspection(), answer()])
    assert analyze(session, "key", "model", alert, {}, Sources(tmp_path)) == proposal()
    assert len(session.calls) == 2
