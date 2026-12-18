import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from crashfix.analysis import AnalysisError, analyze as analyze_report, validate_analysis, validate_proposal
from crashfix.draft import DraftWorkspace


SOURCE = 'koin/src/main/java/example/Counter.kt'
TEST = 'koin/src/test/java/example/CounterTest.kt'


def proposal():
    return {'title': 'Prevent invalid counter state', 'cause': 'A stale callback updates disposed state.', 'solution': 'Ignore callbacks after disposal.', 'uncertainties': ['Original callback ordering is unconfirmed.'], 'preserved_behaviors': ['Active callbacks retain their timing.'], 'regression_tests': [{'path': TEST, 'behavior': 'A disposed counter does not deliver callback state.'}], 'files': [{'path': SOURCE, 'content': 'class Counter { fun value() = 1 }\n'}, {'path': TEST, 'content': 'class CounterTest { @Test fun value() { assertEquals(1, Counter().value()) } }\n'}]}


def report():
    value = proposal()
    del value['files']
    return value


def analyze(session, api_key, model, alert, event, sources, **kwargs):
    with DraftWorkspace(sources.production) as draft:
        return analyze_report(session, api_key, model, alert, event, sources, draft, **kwargs)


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

    def read(self, checkout, path, start=1, end=240, *, max_output_chars=None):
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


def tool_results(body):
    return [item for item in body['input'] if item.get('type') == 'function_call_output']


def usage(input_tokens=100, output_tokens=20, cached_tokens=0, reasoning_tokens=0):
    return {'input_tokens': input_tokens, 'output_tokens': output_tokens,
            'total_tokens': input_tokens + output_tokens,
            'input_tokens_details': {'cached_tokens': cached_tokens},
            'output_tokens_details': {'reasoning_tokens': reasoning_tokens}}


def inspection():
    return {'id': 'response-1', 'status': 'completed', 'usage': usage(), 'output': [
        call('read_file', {'checkout': 'production', 'path': p, 'start': 1, 'end': 240, 'offset': 0}, str(n))
        for n, p in enumerate((SOURCE, TEST))
    ]}


def answer(value=None):
    return {'id': 'response-2', 'status': 'completed', 'usage': usage(), 'output': [{'type': 'message', 'content': [{'type': 'output_text', 'text': json.dumps(report() if value is None else value)}]}]}


@pytest.fixture
def alert():
    return SimpleNamespace(to_json=lambda: json.dumps({'issue_id': 'issue', 'app_id': 'app'}))


def test_one_tool_loop_carries_full_evidence_and_guidance(tmp_path, alert):
    sources = Sources(tmp_path)
    session = Session([inspection(), answer()])
    event = {'breadcrumbs': [{'name': 'screen'}], 'exceptions': [{'frames': [{'symbol': 'callback'}]}], 'logs': ['message']}
    result = analyze(session, 'private-key', 'model', alert, event, sources)
    assert result == report()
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


def test_instrumentation_file_does_not_qualify_as_a_regression_test():
    value = proposal()
    path = TEST.replace('/src/test/', '/src/androidTest/')
    value['files'][1]['path'] = path
    value['regression_tests'][0]['path'] = path
    with pytest.raises(AnalysisError, match='src/test unit tests'):
        validate_proposal(value)


def test_requires_changed_original_source_and_test(tmp_path):
    Sources(tmp_path)
    value = proposal()
    value['files'][0]['content'] = 'class Counter {}\n'
    with pytest.raises(AnalysisError, match='Unchanged'):
        validate_proposal(value, tmp_path)
    value = proposal()
    value['files'][0]['path'] = 'koin/src/main/java/New.kt'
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


@pytest.mark.parametrize('model', ['gpt-6.1-sol', 'gpt-4'])
def test_analysis_uses_bundled_vocabulary_without_download(tmp_path, alert, monkeypatch, model):
    import tiktoken.load
    from crashfix.tokenizer import _load

    def forbidden_download(*args, **kwargs):
        pytest.fail('Analysis must not fetch tokenizer data')

    _load.cache_clear()
    monkeypatch.setenv('TIKTOKEN_CACHE_DIR', str(tmp_path / 'empty-cache'))
    monkeypatch.setattr(tiktoken.load, 'read_file', forbidden_download)
    sources = Sources(tmp_path)
    session = Session([inspection(), answer()])
    assert analyze(session, 'key', model, alert, {}, sources) == report()
    assert 'class Counter {}' in json.loads(session.calls[-1][1]['json']['input'][-2]['output'])['file']


def test_model_cannot_supply_unexecuted_file_replacements_in_final_report(tmp_path, alert):
    with pytest.raises(AnalysisError, match='Invalid proposal fields'):
        analyze(Session([answer(proposal())]), 'key', 'model', alert, {}, Sources(tmp_path))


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


def test_list_files_preserves_every_item_at_exact_utf8_limit(tmp_path, alert, monkeypatch):
    import crashfix.analysis as module

    paths = [SOURCE, 'app/src/main/java/example/한글.kt']
    limit = len(json.dumps(paths, ensure_ascii=False, separators=(',', ':')).encode())
    monkeypatch.setattr(module, 'MAX_TOOL_RESULT_BYTES_PER_ROUND', limit)
    sources = Sources(tmp_path)
    sources.list_files = lambda checkout: paths
    listing = {'status': 'completed', 'usage': usage(), 'output': [
        call('list_files', {'checkout': 'production', 'offset': 0}, 'list'),
    ]}
    session = Session([listing, answer()])
    assert analyze(session, 'key', 'model', alert, {}, sources) == report()
    assert json.loads(session.calls[1][1]['json']['input'][-1]['output']) == paths


def test_list_files_resumes_after_truncated_page_without_gaps(tmp_path, alert):
    sources = Sources(tmp_path)
    paths = [f'app/src/main/java/example/feature{index:03d}/Counter.kt' for index in range(500)]
    sources.list_files = lambda checkout: paths
    seen = []

    class PagingSession:
        def post(self, url, **kwargs):
            outputs = [item for item in kwargs['json']['input'] if item.get('type') == 'function_call_output']
            offset = 0
            if outputs:
                output = outputs[-1]['output']
                assert len(output.encode()) <= 16 * 1024
                page = json.loads(output)
                if isinstance(page, list):
                    seen.extend(page)
                    return Response(answer())
                assert page['truncated'] is True
                assert page['results']
                seen.extend(page['results'])
                offset = page['next_offset']
                assert offset == len(seen)
            return Response({'status': 'completed', 'usage': usage(), 'output': [
                call('list_files', {'checkout': 'production', 'offset': offset}, f'page-{offset}'),
            ]})

    assert analyze(PagingSession(), 'key', 'model', alert, {}, sources) == report()
    assert seen == paths


def test_search_resumes_large_literal_results_in_order(tmp_path, alert):
    from crashfix.source import RepositorySources

    Sources(tmp_path)
    query = 'callback'
    lines = [f'// {query} {index:02d} ' + '호출부 ' * 70 for index in range(80)]
    (tmp_path / SOURCE).write_text('\n'.join(lines) + '\n', encoding='utf-8')
    seen = []
    offset = 0

    class PagingSession:
        def post(self, url, **kwargs):
            nonlocal offset
            outputs = [item for item in kwargs['json']['input'] if item.get('type') == 'function_call_output']
            if outputs:
                output = outputs[-1]['output']
                assert len(output.encode()) <= 16 * 1024
                page = json.loads(output)
                if isinstance(page, list):
                    seen.extend(page)
                    return Response(answer())
                assert page['truncated'] is True and page['results']
                seen.extend(page['results'])
                assert page['next_offset'] == len(seen) > offset
                offset = page['next_offset']
            return Response({'status': 'completed', 'usage': usage(), 'output': [
                call('search_code', {'checkout': 'production', 'query': query, 'offset': offset}, f'hit-{offset}'),
            ]})

    assert analyze(PagingSession(), 'key', 'model', alert, {}, RepositorySources(tmp_path, None)) == report()
    assert seen == [{'path': SOURCE, 'line': number, 'text': line}
                    for number, line in enumerate(lines, 1)]


@pytest.mark.parametrize('spare', [True, False], ids=['small-siblings', 'budget-full'])
def test_parallel_search_redistributes_budget_and_preserves_retry_offset(tmp_path, alert, spare):
    sources = Sources(tmp_path)
    hit = {'path': SOURCE, 'line': 2, 'text': 'callback ' + '호출부 ' * 70}
    hits = [{**hit, 'line': 1}, hit]
    searches = []

    def search(checkout, query):
        searches.append(query)
        return [] if query.startswith('empty') else hits

    def query_call(query, identifier, offset=1):
        return call('search_code', {'checkout': 'production', 'query': query, 'offset': offset}, identifier)

    sources.search = search
    queries = ['callback'] + [f'{"empty" if spare else "callback"}-{i}' for i in range(31)]
    batch = {'status': 'completed', 'usage': usage(), 'output': [
        query_call(query, str(index)) for index, query in enumerate(queries)
    ]}
    retry = {'status': 'completed', 'usage': usage(), 'output': [query_call(queries[-1], 'retry')]}
    session = Session([batch, answer()] if spare else [batch, retry, answer()])
    assert analyze(session, 'key', 'model', alert, {}, sources) == report()
    outputs = session.calls[1][1]['json']['input'][-32:]
    assert [item['call_id'] for item in outputs] == [str(index) for index in range(32)]
    assert sum(len(item['output'].encode()) for item in outputs) <= 16 * 1024
    assert len(json.dumps([hit], ensure_ascii=False).encode()) > 512
    assert json.loads(outputs[0]['output']) == [hit]
    if spare:
        assert all(json.loads(item['output']) == [] for item in outputs[1:])
        assert searches == queries
    else:
        message = json.loads(outputs[-1]['output'])
        assert 'fewer parallel calls' in message['error']
        assert 'same offset' in message['error']
        assert 'next_offset' not in message
        assert json.loads(session.calls[2][1]['json']['input'][-1]['output']) == [hit]
        assert searches == queries


def test_tight_token_budget_delivers_empty_parallel_searches(tmp_path, alert, monkeypatch):
    import crashfix.analysis as module

    from crashfix.tokenizer import analysis_encoding

    encoding = analysis_encoding('model')
    sources = Sources(tmp_path)
    seen = []
    queries = [f'callback{index}' for index in range(32)]

    def search(checkout, query):
        seen.append(query)
        return []

    def result_tokens(identifier, output):
        message = {'type': 'function_call_output', 'call_id': identifier, 'output': output}
        return len(encoding.encode_ordinary(json.dumps(message, separators=(',', ':')))) + 8

    sources.search = search
    first = inspection()
    first['usage'] = usage(input_tokens=40_000, output_tokens=60)
    first_result_tokens = sum(
        result_tokens(str(index), json.dumps({'file': (tmp_path / path).read_text(), 'guidance': []},
                                             separators=(',', ':')))
        for index, path in enumerate((SOURCE, TEST))
    )
    empty_tokens = sum(result_tokens(query, '[]') for query in queries)
    retry_tokens = sum(result_tokens(query, '{"error":"Retry with fewer parallel calls at the same offset."}')
                       for query in queries)
    tool_tokens = (empty_tokens + retry_tokens) // 2
    assert empty_tokens < tool_tokens < retry_tokens
    growth = 2 * tool_tokens
    final_instruction_tokens = len(encoding.encode_ordinary(
        json.dumps(module._FINAL_MESSAGE, ensure_ascii=False, separators=(',', ':')),
    )) + 8
    monkeypatch.setattr(module, 'MAX_INPUT_TOKENS',
                        40_000 + 2 * (40_060 + first_result_tokens) + final_instruction_tokens + growth)

    batch = {'status': 'completed', 'usage': usage(input_tokens=40_060 + first_result_tokens,
                                                  output_tokens=tool_tokens), 'output': [
        call('search_code', {'checkout': 'production', 'query': query, 'offset': 0}, query)
        for query in queries
    ]}
    session = Session([first, batch, answer()])
    assert analyze(session, 'key', 'model', alert, {}, sources) == report()
    assert seen == queries
    outputs = tool_results(session.calls[-1][1]['json'])[-len(queries):]
    assert [(item['call_id'], json.loads(item['output'])) for item in outputs] == [
        (query, []) for query in queries
    ]


@pytest.mark.parametrize('large_first', [True, False])
def test_final_round_reserves_a_first_page_for_each_list(tmp_path, alert, monkeypatch, large_first):
    import crashfix.analysis as module

    monkeypatch.setattr(module, 'MAX_ROUNDS', 2)
    sources = Sources(tmp_path)
    large = [f'app/{index:02d}/' + 'x' * 580 + '.kt' for index in range(38)]
    small = ['app/' + 's' * 980 + '.kt']
    sources.list_files = lambda checkout: large if checkout == 'production' else small
    sources.search = lambda checkout, query: []
    listing = {
        'large': call('list_files', {'checkout': 'production', 'offset': 0}, 'large'),
        'small': call('list_files', {'checkout': 'release', 'offset': 0}, 'small'),
    }
    empty = [call('search_code', {'checkout': 'production', 'query': f'none-{index}', 'offset': 0},
                  f'empty-{index}') for index in range(30)]
    first, last = ('large', 'small') if large_first else ('small', 'large')
    session = Session([{'status': 'completed', 'usage': usage(),
                        'output': [listing[first], *empty, listing[last]]}, answer()])
    assert analyze(session, 'key', 'model', alert, {}, sources) == report()
    final = session.calls[-1][1]['json']
    assert final['tool_choice'] == 'none'
    outputs = {item['call_id']: item['output'] for item in tool_results(final)}
    assert sum(len(output.encode()) for output in outputs.values()) <= 16 * 1024
    assert json.loads(outputs['small']) == small
    assert all(json.loads(outputs[f'empty-{index}']) == [] for index in range(30))
    page = json.loads(outputs['large'])
    assert page['results'] == large[:page['next_offset']]
    assert 1 < page['next_offset'] < len(large)


def test_final_round_receives_both_parallel_lists_when_their_total_fits(tmp_path, alert, monkeypatch):
    import crashfix.analysis as module

    monkeypatch.setattr(module, 'MAX_ROUNDS', 2)
    sources = Sources(tmp_path)
    large = [f'app/src/main/java/{"x" * 80}/File{i:03}.kt' for i in range(110)]
    small = [f'app/src/main/java/example/Small{i}.kt' for i in range(20)]
    sources.list_files = lambda checkout: large if checkout == 'production' else small
    batch = {'status': 'completed', 'usage': usage(), 'output': [
        call('list_files', {'checkout': 'production', 'offset': 0}, 'large'),
        call('list_files', {'checkout': 'release', 'offset': 0}, 'small'),
    ]}
    session = Session([batch, answer()])
    assert analyze(session, 'key', 'model', alert, {}, sources) == report()
    final = session.calls[-1][1]['json']
    assert final['tool_choice'] == 'none'
    outputs = [item['output'] for item in tool_results(final)]
    assert 8 * 1024 < len(outputs[0].encode())
    assert sum(len(item.encode()) for item in outputs) <= 16 * 1024
    assert [json.loads(item) for item in outputs] == [large, small]


def test_parallel_read_uses_spare_space_for_guide_text_after_complete_source(tmp_path, alert, monkeypatch):
    import crashfix.analysis as module
    from crashfix.source import RepositorySources

    monkeypatch.setattr(module, 'MAX_ROUNDS', 2)
    Sources(tmp_path)
    source = '//' + 's' * 3_070
    guide = Path(SOURCE).parent / 'AGENTS.md'
    guide_text = 'Preserve timing. ' + 'g' * 6_100
    (tmp_path / SOURCE).write_text(source + '\n', encoding='utf-8')
    (tmp_path / guide).write_text(guide_text + '\n', encoding='utf-8')

    batch = {'status': 'completed', 'usage': usage(), 'output': [
        call('read_file', {'checkout': 'production', 'path': SOURCE, 'start': 1, 'end': 1, 'offset': 0}, 'source'),
        call('read_file', {'checkout': 'production', 'path': TEST, 'start': 1, 'end': 1, 'offset': 0}, 'test'),
    ]}
    session = Session([batch, answer()])
    assert analyze(session, 'key', 'model', alert, {}, RepositorySources(tmp_path, None)) == report()
    final = session.calls[-1][1]['json']
    assert final['tool_choice'] == 'none'
    source_output, test_output = [item['output'] for item in tool_results(final)]
    assert 8 * 1024 < len(source_output.encode())
    assert len(source_output.encode()) + len(test_output.encode()) <= 16 * 1024
    assert json.loads(source_output) == {
        'file': '1: ' + source, 'guidance': [{'path': guide.as_posix(), 'text': '1: ' + guide_text}],
    }
    assert json.loads(test_output)['file'] == '1: class CounterTest {}'


def test_parallel_read_can_resume_omitted_guide_text_after_lookup_limit(tmp_path, alert, monkeypatch):
    import crashfix.analysis as module
    from crashfix.source import RepositorySources

    monkeypatch.setattr(module, 'MAX_TOOLS', 2)
    Sources(tmp_path)
    paths = [Path(SOURCE), Path(TEST)]
    source = '//' + 's' * 3_070
    guide_texts = {}
    for index, path in enumerate(paths):
        (tmp_path / path).write_text(source + '\n', encoding='utf-8')
        guide = path.parent / 'AGENTS.md'
        text = f'Preserve timing {index}. ' + 'g' * 6_100
        (tmp_path / guide).write_text(text + '\n', encoding='utf-8')
        guide_texts[guide.as_posix()] = '1: ' + text

    batch = {'status': 'completed', 'usage': usage(), 'output': [
        call('read_file', {'checkout': 'production', 'path': path.as_posix(),
                           'start': 1, 'end': 1, 'offset': 0}, f'file-{index}')
        for index, path in enumerate(paths)
    ]}

    class PagingSession:
        def post(self, url, **kwargs):
            body = kwargs['json']
            outputs = [item['output'] for item in body['input'] if item.get('type') == 'function_call_output']
            if not outputs:
                return Response(batch)
            if len(outputs) == 2:
                assert body.get('tool_choice') != 'none'
                assert sum(len(output.encode()) for output in outputs) <= 16 * 1024
                continuation = []
                for path, output in zip(paths, outputs):
                    page = json.loads(output)
                    assert page['file'] == '1: ' + source
                    assert 'next_offset' not in page
                    guide = page['guidance'][0]
                    if 'text' in guide:
                        assert guide['text'] == guide_texts[guide['path']]
                    else:
                        continuation.append(call('list_guidance', {
                            'checkout': 'production', 'path': path.as_posix(),
                            'offset': page['guidance_next_offset'], 'text_offset': 0,
                        }, guide['path']))
                assert len(continuation) == 1
                return Response({'status': 'completed', 'usage': usage(), 'output': continuation})
            page = json.loads(outputs[-1])
            guide_path = tool_results(body)[-1]['call_id']
            assert page == [{'path': guide_path, 'text': guide_texts[guide_path]}]
            return Response(answer())

    assert analyze(PagingSession(), 'key', 'model', alert, {}, RepositorySources(tmp_path, None)) == report()


def test_guidance_cursor_skips_the_first_guide_already_inlined(tmp_path, alert, monkeypatch):
    import crashfix.analysis as module
    from crashfix.source import RepositorySources

    monkeypatch.setattr(module, 'MAX_TOOLS', 1)
    Sources(tmp_path)
    directory = Path(SOURCE).parent
    first = directory / 'AGENTS.md'
    second = directory / 'CLAUDE.md'
    first_text, second_text = 'a' * 15_000, '가' * 2_000
    for path, text in ((first, first_text), (second, second_text)):
        (tmp_path / path).write_text(text + '\n', encoding='utf-8')

    class PagingSession:
        def post(self, url, **kwargs):
            body = kwargs['json']
            results = tool_results(body)
            if not results:
                invocation = call('read_file', {'checkout': 'production', 'path': SOURCE,
                                                'start': 1, 'end': 1, 'offset': 0}, 'source')
            elif len(results) == 1:
                assert body.get('tool_choice') != 'none'
                page = json.loads(results[-1]['output'])
                assert page['guidance'] == [
                    {'path': first.as_posix(), 'text': '1: ' + first_text},
                    {'path': second.as_posix()},
                ]
                assert page['guidance_next_offset'] == 1
                invocation = call('list_guidance', {'checkout': 'production', 'path': SOURCE,
                                                    'offset': page['guidance_next_offset'], 'text_offset': 0}, 'guide')
            else:
                assert body['tool_choice'] == 'none'
                assert json.loads(results[-1]['output']) == [
                    {'path': second.as_posix(), 'text': '1: ' + second_text},
                ]
                return Response(answer())
            return Response({'status': 'completed', 'usage': usage(), 'output': [invocation]})

    assert analyze(PagingSession(), 'key', 'model', alert, {}, RepositorySources(tmp_path, None)) == report()


def test_list_guidance_can_page_a_single_oversized_unicode_body(tmp_path, alert):
    from crashfix.source import RepositorySources

    Sources(tmp_path)
    path = Path(SOURCE)
    guide = path.parent / 'AGENTS.md'
    text = '한🙂"\\' * 4_000
    (tmp_path / guide).write_text(text + '\n', encoding='utf-8')
    chunks = []
    offset = text_offset = 0

    class PagingSession:
        def post(self, url, **kwargs):
            nonlocal offset, text_offset
            outputs = [item['output'] for item in kwargs['json']['input']
                       if item.get('type') == 'function_call_output']
            if not outputs:
                invocation = call('read_file', {'checkout': 'production', 'path': SOURCE,
                                                'start': 1, 'end': 1, 'offset': 0}, 'source')
            else:
                assert len(outputs[-1].encode()) <= 16 * 1024
                page = json.loads(outputs[-1])
                if len(outputs) == 1:
                    assert page['file'] == '1: class Counter {}'
                    offset = page['guidance_next_offset']
                else:
                    entries = page if isinstance(page, list) else page['results']
                    for entry in entries:
                        assert entry['path'] == guide.as_posix()
                        assert entry['text_offset'] == sum(map(len, chunks))
                        chunks.append(entry['text'])
                    if isinstance(page, list):
                        return Response(answer())
                    assert page['next_offset'] == offset == 0
                    assert page['next_text_offset'] == sum(map(len, chunks)) > text_offset
                    text_offset = page['next_text_offset']
                invocation = call('list_guidance', {'checkout': 'production', 'path': SOURCE,
                                                    'offset': offset, 'text_offset': text_offset},
                                  f'guidance-{offset}-{text_offset}')
            return Response({'status': 'completed', 'usage': usage(), 'output': [invocation]})

    assert analyze(PagingSession(), 'key', 'model', alert, {}, RepositorySources(tmp_path, None)) == report()
    assert ''.join(chunks) == '1: ' + text


def test_undelivered_search_can_be_retrieved_after_all_60_lookups_execute(tmp_path, alert):
    sources = Sources(tmp_path)
    queries = [f'callback{i}' for i in range(60)]
    searched = []

    def search(checkout, query):
        searched.append(query)
        return [{'path': SOURCE, 'line': 1, 'text': query + '호출부 ' * 60}]

    def search_call(query, identifier=None):
        return call('search_code', {'checkout': 'production', 'query': query, 'offset': 0}, identifier or query)

    sources.search = search
    batch = {'status': 'completed', 'usage': usage(), 'output': [search_call(query) for query in queries]}
    replay = {'status': 'completed', 'usage': usage(), 'output': [
        search_call(queries[-1], 'replay'), search_call('uncached'),
    ]}
    session = Session([batch, replay, answer()])
    assert analyze(session, 'key', 'model', alert, {}, sources) == report()
    lookup = session.calls[1][1]['json']
    assert lookup.get('tool_choice') != 'none'
    assert 'same offset' in json.loads(lookup['input'][-1]['output'])['error']
    recovered, blocked = [json.loads(item['output']) for item in tool_results(session.calls[2][1]['json'])[-2:]]
    assert recovered == [{'path': SOURCE, 'line': 1, 'text': queries[-1] + '호출부 ' * 60}]
    assert 'Tool budget reached' in blocked['error']
    assert searched == queries


def test_oversized_guidance_paths_can_be_paged_without_blocking_source(tmp_path, alert):
    from crashfix.source import RepositorySources

    folders = [f'{i:02}' + 'submodule' * 9 for i in range(22)]
    path = Path(*folders, 'Example.kt')
    directory = (tmp_path / path).parent
    directory.mkdir(parents=True)
    (tmp_path / path).write_text('class Example\n', encoding='utf-8')
    expected = []
    for parent in path.parents:
        if parent == Path('.'):
            continue
        guide = parent / 'AGENTS.md'
        (tmp_path / guide).write_text('Preserve existing timing.', encoding='utf-8')
        expected.append({'path': guide.as_posix(), 'text': '1: Preserve existing timing.'})
    assert len(json.dumps(expected).encode()) > 16 * 1024

    first = {'status': 'completed', 'usage': usage(), 'output': [
        call('read_file', {'checkout': 'production', 'path': path.as_posix(),
                           'start': 1, 'end': 1, 'offset': 0}, 'source'),
    ]}
    seen = []
    offset = 0

    class PagingSession:
        def post(self, url, **kwargs):
            nonlocal offset
            outputs = [item for item in kwargs['json']['input'] if item.get('type') == 'function_call_output']
            if not outputs:
                return Response(first)
            output = outputs[-1]['output']
            assert len(output.encode()) <= 16 * 1024
            page = json.loads(output)
            if len(outputs) == 1:
                assert page == {'file': '1: class Example', 'guidance_next_offset': 0}
            elif isinstance(page, list):
                seen.extend(page)
                return Response(answer())
            else:
                seen.extend(page['results'])
                offset = page['next_offset']
            text_offset = page.get('next_text_offset', 0)
            return Response({'status': 'completed', 'usage': usage(), 'output': [
                call('list_guidance', {'checkout': 'production', 'path': path.as_posix(),
                                       'offset': offset, 'text_offset': text_offset},
                     f'guide-{offset}-{text_offset}'),
            ]})

    assert analyze(PagingSession(), 'key', 'model', alert, {}, RepositorySources(tmp_path, None)) == report()
    recovered = {}
    for entry in seen:
        text = recovered.get(entry['path'], '')
        assert entry.get('text_offset', 0) == len(text)
        recovered[entry['path']] = text + entry['text']
    assert list(recovered.items()) == [(entry['path'], entry['text']) for entry in expected]


@pytest.mark.parametrize(('depth', 'source_length'), [(19, 500), (12, 11 * 1024)], ids=['short', 'long'])
def test_last_source_read_keeps_file_whole_when_guidance_would_force_a_partial_page(
    tmp_path, alert, monkeypatch, depth, source_length,
):
    import crashfix.analysis as module
    from crashfix.source import RepositorySources

    monkeypatch.setattr(module, 'MAX_ROUNDS', 2)
    path = Path(*(f'{index:02}' + 'x' * 80 for index in range(depth)), 'Example.kt')
    (tmp_path / path).parent.mkdir(parents=True)
    line = 'val message = "' + 'x' * source_length + '"'
    (tmp_path / path).write_text(line + '\n', encoding='utf-8')
    guides = []
    for parent in path.parents:
        if parent == Path('.'):
            continue
        guide = parent / 'AGENTS.md'
        (tmp_path / guide).write_text('Preserve existing timing.', encoding='utf-8')
        guides.append({'path': guide.as_posix()})
    source = '1: ' + line
    minimum = json.dumps({'file': source[:min(1_024, len(source))], 'guidance': guides,
                          'guidance_next_offset': 0, 'next_offset': 1_024}, separators=(',', ':'))
    whole_file = json.dumps({'file': source, 'guidance': guides}, separators=(',', ':'))
    assert len(whole_file.encode()) > 16 * 1024
    if source_length > 1_024:
        assert len(minimum.encode()) <= 16 * 1024

    first = {'status': 'completed', 'usage': usage(), 'output': [
        call('read_file', {'checkout': 'production', 'path': path.as_posix(),
                           'start': 1, 'end': 1, 'offset': 0}, 'source'),
    ]}
    session = Session([first, answer()])
    assert analyze(session, 'key', 'model', alert, {}, RepositorySources(tmp_path, None)) == report()
    final = session.calls[-1][1]['json']
    assert final['tool_choice'] == 'none'
    assert json.loads(tool_results(final)[-1]['output']) == {'file': source, 'guidance_next_offset': 0}


def test_read_file_reserves_guidance_path_before_sizing_source_chunk(tmp_path, alert):
    from crashfix.source import RepositorySources

    Sources(tmp_path)
    guide = Path(SOURCE).parent / 'AGENTS.md'
    (tmp_path / guide).write_text('Preserve existing timing.', encoding='utf-8')
    empty_result = '{"file":"","guidance":[]}'
    line = 'x' * (16 * 1024 - len(empty_result) - len('1: '))
    (tmp_path / SOURCE).write_text(line + '\n', encoding='utf-8')
    response = {'status': 'completed', 'usage': usage(), 'output': [
        call('read_file', {'checkout': 'production', 'path': SOURCE, 'start': 1, 'end': 1, 'offset': 0}, 'source'),
    ]}
    session = Session([response, answer()])
    assert analyze(session, 'key', 'model', alert, {}, RepositorySources(tmp_path, None)) == report()
    output = tool_results(session.calls[-1][1]['json'])[-1]['output']
    assert len(output.encode()) <= 16 * 1024
    page = json.loads(output)
    assert page['guidance'] == [{'path': guide.as_posix()}]
    assert page['guidance_next_offset'] == 0
    assert 0 < page['next_offset'] == len(page['file']) < len('1: ' + line)
    assert ('1: ' + line).startswith(page['file'])


def test_read_file_keeps_source_when_ancestor_guidance_exceeds_limit(tmp_path, alert):
    from crashfix.source import RepositorySources

    Sources(tmp_path)
    directory = (tmp_path / SOURCE).parent
    (directory / 'AGENTS.md').write_text('긴 지침\n' * 239 + '긴 지침' * 4_000, encoding='utf-8')
    (directory / 'CLAUDE.md').write_text('Preserve active callbacks.', encoding='utf-8')
    reading = {'status': 'completed', 'usage': usage(), 'output': [
        call('read_file', {'checkout': 'production', 'path': SOURCE, 'start': 1, 'end': 1, 'offset': 0}, 'source'),
    ]}
    session = Session([reading, answer()])
    assert analyze(session, 'key', 'model', alert, {}, RepositorySources(tmp_path, None)) == report()
    output = session.calls[1][1]['json']['input'][-1]['output']
    assert len(output.encode()) <= 16 * 1024
    assert json.loads(output) == {
        'file': '1: class Counter {}',
        'guidance': [
            {'path': (directory / 'AGENTS.md').relative_to(tmp_path).as_posix()},
            {'path': (directory / 'CLAUDE.md').relative_to(tmp_path).as_posix(),
             'text': '1: Preserve active callbacks.'},
        ],
        'guidance_next_offset': 0,
    }


def test_read_file_resumes_long_unicode_line_beyond_source_output_bound(tmp_path, alert, monkeypatch):
    import crashfix.analysis as module
    from crashfix.source import RepositorySources

    monkeypatch.setattr(module, 'MAX_ROUNDS', 8)  # Exercise the cursor across more than one job's horizon.
    Sources(tmp_path)
    line = 'x' * 66_000 + '한🙂"\\' * 2_000
    (tmp_path / SOURCE).write_text(line + '\n', encoding='utf-8')
    chunks = []
    offset = 0

    class PagingSession:
        def post(self, url, **kwargs):
            nonlocal offset
            outputs = [item for item in kwargs['json']['input'] if item.get('type') == 'function_call_output']
            if outputs:
                output = outputs[-1]['output']
                assert len(output.encode()) <= 16 * 1024
                page = json.loads(output)
                chunks.append(page['file'])
                if 'next_offset' not in page:
                    return Response(answer())
                assert page['next_offset'] == offset + len(page['file']) > offset
                offset = page['next_offset']
            return Response({'status': 'completed', 'usage': usage(), 'output': [
                call('read_file', {'checkout': 'production', 'path': SOURCE,
                                   'start': 1, 'end': 1, 'offset': offset}, f'line-{offset}'),
            ]})

    assert analyze(PagingSession(), 'key', 'model', alert, {}, RepositorySources(tmp_path, None)) == report()
    assert ''.join(chunks) == '1: ' + line


def test_test_package_does_not_bypass_production_file_scope(tmp_path):
    Sources(tmp_path)
    value = proposal()
    value['files'][1]['path'] = 'koin/src/main/java/tests/NewTest.kt'
    value['regression_tests'][0]['path'] = value['files'][1]['path']
    with pytest.raises(AnalysisError, match='existing'):
        validate_proposal(value, tmp_path)


def test_malformed_arrays_fail_explicitly():
    value = proposal()
    value['files'] = 'not an array'
    with pytest.raises(AnalysisError, match='arrays'):
        validate_proposal(value)


@pytest.mark.parametrize(('field', 'invalid'), [
    ('regression_tests', []),
    ('regression_tests', [{'path': TEST, 'behavior': ''}]),
    ('preserved_behaviors', []),
])
def test_completed_analysis_survives_invalid_patch_without_second_generation(tmp_path, alert, field, invalid):
    value = report()
    value[field] = invalid
    session = Session([inspection(), answer(value)])
    result = analyze(session, 'key', 'model', alert, {}, Sources(tmp_path))
    assert result == value
    assert result['cause'] == report()['cause']
    assert validate_analysis(result) is result
    with pytest.raises(AnalysisError):
        validate_proposal({**result, 'files': proposal()['files']}, tmp_path)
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
    value = report()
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


def test_many_source_rounds_with_opaque_reasoning_use_reported_tokens(tmp_path, alert, monkeypatch):
    import crashfix.analysis as module

    monkeypatch.setattr(module, 'MAX_ROUNDS', 8)  # Isolate the reasoning transport from the turn limit.
    rounds = []
    for index in range(6):
        response = inspection()
        response['usage'] = usage(cached_tokens=90, reasoning_tokens=10)
        response['output'].insert(0, {'type': 'reasoning', 'id': f'reason-{index}',
                                      'summary': [], 'encrypted_content': str(index) * 100_000})
        rounds.append(response)
    session = Session([*rounds, answer()])
    event = {'logs': ['完整 evidence ' * 4000]}
    assert analyze(session, 'key', 'model', alert, event, Sources(tmp_path)) == report()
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
            input_tokens = 4_000 + sum(len(item['output'].encode()) // 3 for item in outputs)
            charged_input += input_tokens
            assert charged_input <= 50_000
            if body.get('tool_choice') == 'none':
                listing = json.loads(outputs[0]['output'])
                assert listing['truncated'] is True
                assert listing['results'] == paths[:listing['next_offset']]
                assert 0 < listing['next_offset'] < len(paths)
                assert json.loads(inputs[0]['content'])['event'] == event
                assert any('class Counter {}' in item['output'] for item in outputs[1:])
                response = answer()
            elif requests == 1:
                response = {'output': [call('list_files', {'checkout': 'production', 'offset': 0}, 'list')]}
            else:
                response = {'output': [call('read_file', {
                    'checkout': 'production', 'path': SOURCE, 'start': 1, 'end': 20, 'offset': 0,
                }, f'read-{requests}')]}
            response['usage'] = usage(input_tokens=input_tokens, cached_tokens=input_tokens - 100)
            return Response(response)

    assert analyze(MeteredSession(), 'key', 'model', alert, event, sources) == report()
    assert requests >= 3


def test_token_budget_keeps_next_page_when_lookup_and_final_both_fit(tmp_path, alert, monkeypatch):
    import crashfix.analysis as module

    # 40k used leaves 95k. A 16 KiB page is far fewer than 16k model tokens.
    monkeypatch.setattr(module, 'MAX_INPUT_TOKENS', 135_000)
    sources = Sources(tmp_path)
    paths = [f'app/src/main/java/example/{index:03d}/LongRestaurantOpeningHoursConfiguration.kt'
             for index in range(300)]
    sources.list_files = lambda checkout: paths
    seen = []

    class PagingSession:
        def post(self, url, **kwargs):
            body = kwargs['json']
            outputs = [item for item in body['input'] if item.get('type') == 'function_call_output']
            if not outputs:
                offset, tokens = 0, 40_000
            elif len(outputs) == 1:
                assert body.get('tool_choice') != 'none'
                output = outputs[-1]['output']
                assert 16_000 < len(output.encode()) <= 16 * 1024
                page = json.loads(output)
                seen.extend(page['results'])
                offset, tokens = page['next_offset'], 44_000
            else:
                assert body['tool_choice'] == 'none'
                seen.extend(json.loads(outputs[-1]['output']))
                final = answer()
                final['usage'] = usage(input_tokens=46_000)
                return Response(final)
            return Response({'status': 'completed', 'usage': usage(input_tokens=tokens), 'output': [
                call('list_files', {'checkout': 'production', 'offset': offset}, f'page-{offset}'),
            ]})

    assert analyze(PagingSession(), 'key', 'gpt-6.1-sol', alert, {}, sources) == report()
    assert seen == paths


def test_previous_large_growth_does_not_block_a_smaller_lookup(tmp_path, alert, monkeypatch):
    import crashfix.analysis as module

    monkeypatch.setattr(module, 'MAX_INPUT_TOKENS', 135_000)
    sources = Sources(tmp_path)
    hits = [{'path': SOURCE, 'line': index + 1, 'text': f'callback({index}) ' + '호출부 ' * 9}
            for index in range(80)]
    assert len(json.dumps(hits, ensure_ascii=False).encode()) < 16 * 1024
    sources.search = lambda checkout, query: hits
    first = inspection()
    first['usage'] = usage(input_tokens=40_000, output_tokens=3_700)
    lookup = {'status': 'completed', 'usage': usage(input_tokens=46_000, output_tokens=200), 'output': [
        call('search_code', {'checkout': 'production', 'query': 'callback', 'offset': 0}, 'next'),
    ]}
    final = answer()
    final['usage'] = usage(input_tokens=48_000)
    session = Session([first, lookup, final])
    assert analyze(session, 'key', 'model', alert, {}, sources) == report()
    inquiry = session.calls[1][1]['json']
    assert 'tool_choice' not in inquiry
    assert 200 <= inquiry['max_output_tokens'] < 1_600
    completion = session.calls[2][1]['json']
    assert completion['tool_choice'] == 'none'
    page = json.loads(tool_results(completion)[-1]['output'])
    assert 0 < page['next_offset'] < len(hits)
    assert page['results'] == hits[:page['next_offset']]


def test_unused_lookup_output_allowance_goes_to_evidence_before_final_answer(tmp_path, alert, monkeypatch):
    import crashfix.analysis as module

    monkeypatch.setattr(module, 'MAX_ROUNDS', 3)
    sources = Sources(tmp_path)
    encoding = module.analysis_encoding('model')

    def message_tokens(identifier, output):
        message = {'type': 'function_call_output', 'call_id': identifier, 'output': output}
        return len(encoding.encode_ordinary(json.dumps(message, separators=(',', ':')))) + 8

    paths = [f'app/src/main/java/example/{index:03d}/RestaurantOpeningHoursProvider.kt'
             for index in range(90)]
    result_tokens = message_tokens('paths', json.dumps(paths, separators=(',', ':')))
    assert 1_000 < result_tokens < 1_800
    sources.list_files = lambda checkout: paths
    initial = inspection()
    initial['usage'] = usage(input_tokens=10_000, output_tokens=60)
    initial_tools = sum(message_tokens(str(index), json.dumps({
        'file': (tmp_path / path).read_text(), 'guidance': [],
    }, separators=(',', ':'))) for index, path in enumerate((SOURCE, TEST)))
    lookup_input = 10_060 + initial_tools
    final_instructions = len(encoding.encode_ordinary(
        json.dumps(module._FINAL_MESSAGE, ensure_ascii=False, separators=(',', ':')),
    )) + 8
    monkeypatch.setattr(module, 'MAX_INPUT_TOKENS', 10_000 + 2 * lookup_input + final_instructions + 2_000)
    lookup = {'status': 'completed', 'usage': usage(input_tokens=lookup_input, output_tokens=200), 'output': [
        call('list_files', {'checkout': 'production', 'offset': 0}, 'paths'),
    ]}
    session = Session([initial, lookup, answer()])
    assert analyze(session, 'key', 'model', alert, {}, sources) == report()
    assert session.calls[1][1]['json']['max_output_tokens'] == 1_000
    final = session.calls[-1][1]['json']
    assert final['tool_choice'] == 'none'
    assert json.loads(tool_results(final)[-1]['output']) == paths


def test_lookup_output_limit_retries_once_with_the_last_complete_input(tmp_path, alert, monkeypatch):
    import crashfix.analysis as module

    monkeypatch.setattr(module, 'MAX_INPUT_TOKENS', 135_000)
    first = inspection()
    first['usage'] = usage(input_tokens=40_000, output_tokens=2_800)
    truncated = {
        'status': 'incomplete', 'incomplete_details': {'reason': 'max_output_tokens'},
        'usage': usage(input_tokens=46_000, output_tokens=1_104),
        'output': [{'type': 'message', 'content': [{'type': 'output_text', 'text': '{"title":"Partial'}]}],
    }
    session = Session([first, truncated, answer()])
    assert analyze(session, 'key', 'model', alert, {}, Sources(tmp_path)) == report()
    assert len(session.calls) == 3
    lookup = session.calls[1][1]['json']
    final = session.calls[2][1]['json']
    assert 'tool_choice' not in lookup
    assert lookup['max_output_tokens'] == 1_104
    assert final['tool_choice'] == 'none'
    assert final['max_output_tokens'] == 4_096
    assert final['instructions'] == lookup['instructions']
    assert final['input'][:-1] == lookup['input']
    assert final['input'][-1]['role'] == 'developer'
    assert '추가 조회 없이' in final['input'][-1]['content']
    assert json.loads(tool_results(final)[-2]['output'])['file'] == 'class Counter {}\n'


@pytest.mark.parametrize(('reason', 'already_final'), [('content_filter', False), ('max_output_tokens', True)])
def test_incomplete_analysis_does_not_retry_content_filter_or_final_round(tmp_path, alert, monkeypatch,
                                                                         reason, already_final):
    import crashfix.analysis as module

    if already_final:
        monkeypatch.setattr(module, 'MAX_ROUNDS', 1)
    session = Session([{
        'status': 'incomplete', 'incomplete_details': {'reason': reason},
        'usage': usage(), 'output': [],
    }])
    with pytest.raises(AnalysisError, match='Responses output incomplete'):
        analyze(session, 'key', 'model', alert, {}, Sources(tmp_path))
    assert len(session.calls) == 1


def test_model_can_finish_immediately_with_reduced_output_allowance(tmp_path, alert):
    first = inspection()
    first['usage'] = usage(output_tokens=3_000)
    final = answer()
    final['usage'] = usage(output_tokens=800)
    session = Session([first, final])
    assert analyze(session, 'key', 'model', alert, {}, Sources(tmp_path)) == report()
    assert len(session.calls) == 2
    completion = session.calls[-1][1]['json']
    assert 'tool_choice' not in completion
    assert completion['max_output_tokens'] == 904


def test_full_final_allowance_survives_truncated_automatic_answer(tmp_path, alert):
    first = inspection()
    first['usage'] = usage(output_tokens=1_000)
    truncated = {'status': 'incomplete', 'incomplete_details': {'reason': 'max_output_tokens'},
                 'usage': usage(output_tokens=2_904), 'output': []}
    final = answer()
    final['usage'] = usage(output_tokens=4_000)
    session = Session([first, truncated, final])
    assert analyze(session, 'key', 'model', alert, {}, Sources(tmp_path)) == report()
    lookup, completion = [request['json'] for _, request in session.calls[1:]]
    assert 'tool_choice' not in lookup
    assert lookup['max_output_tokens'] == 2_904
    assert completion['tool_choice'] == 'none'
    assert completion['max_output_tokens'] == 4_096
    assert completion['instructions'] == lookup['instructions']
    assert completion['input'][:-1] == lookup['input']


def test_final_answer_starts_when_full_reserve_leaves_too_little_for_lookup(tmp_path, alert):
    first = inspection()
    first['usage'] = usage(output_tokens=3_777)
    session = Session([first, answer()])
    assert analyze(session, 'key', 'model', alert, {}, Sources(tmp_path)) == report()
    final = session.calls[1][1]['json']
    assert final['tool_choice'] == 'none'
    assert final['max_output_tokens'] == 4_096


def test_remaining_4000_output_tokens_allow_source_continuation_and_final_answer(tmp_path, alert, monkeypatch):
    import crashfix.analysis as module

    monkeypatch.setattr(module, 'MAX_ROUNDS', 3)
    sources = Sources(tmp_path)
    line = 'x' * 17_000
    (tmp_path / SOURCE).write_text(line, encoding='utf-8')

    def read_page(offset, output_tokens):
        return {'status': 'completed', 'usage': usage(output_tokens=output_tokens), 'output': [
            call('read_file', {'checkout': 'production', 'path': SOURCE,
                               'start': 1, 'end': 1, 'offset': offset}, f'source-{offset}'),
        ]}

    class PagingSession:
        def post(self, url, **kwargs):
            body = kwargs['json']
            outputs = [item for item in body['input'] if item.get('type') == 'function_call_output']
            if not outputs:
                return Response(read_page(0, 4_000))
            first_page = json.loads(outputs[0]['output'])
            if len(outputs) == 1:
                assert 'tool_choice' not in body
                assert 300 <= body['max_output_tokens'] < 4_000
                return Response(read_page(first_page['next_offset'], 300))
            assert body['tool_choice'] == 'none'
            last_page = json.loads(outputs[-1]['output'])
            assert first_page['file'] + last_page['file'] == line
            assert 'next_offset' not in last_page
            return Response(answer())

    assert analyze(PagingSession(), 'key', 'model', alert, {}, sources) == report()


def test_single_guidance_lookup_can_use_a_token_budget_smaller_than_its_body(tmp_path, alert, monkeypatch):
    import crashfix.analysis as module

    monkeypatch.setattr(module, 'MAX_INPUT_TOKENS', 80_000)
    monkeypatch.setattr(module, 'MAX_ROUNDS', 3)
    sources = Sources(tmp_path)
    (tmp_path / SOURCE).write_text('s' * 12_000, encoding='utf-8')
    guide = Path(SOURCE).parent / 'AGENTS.md'
    text = '한글 🙂;' * 560
    assert 5_000 < len(text.encode()) < 8_000
    (tmp_path / guide).write_text(text, encoding='utf-8')

    class SessionWithTightGuidanceBudget:
        def post(self, url, **kwargs):
            body = kwargs['json']
            outputs = [item for item in body['input'] if item.get('type') == 'function_call_output']
            if not outputs:
                invocation = call('read_file', {'checkout': 'production', 'path': SOURCE,
                                                'start': 1, 'end': 1, 'offset': 0}, 'source')
                return Response({'status': 'completed', 'usage': usage(input_tokens=1_000),
                                 'output': [invocation]})
            if len(outputs) == 1:
                offset = json.loads(outputs[0]['output'])['guidance_next_offset']
                invocation = call('list_guidance', {'checkout': 'production', 'path': SOURCE,
                                                    'offset': offset, 'text_offset': 0}, 'guide')
                return Response({'status': 'completed', 'usage': usage(input_tokens=39_000, output_tokens=200),
                                 'output': [invocation]})
            assert body['tool_choice'] == 'none'
            page = json.loads(outputs[-1]['output'])
            entry, = page['results']
            assert entry['path'] == guide.as_posix()
            assert entry['text_offset'] == page['next_offset'] == 0
            assert 0 < page['next_text_offset'] == len(entry['text']) < len(text)
            assert entry['text'] == text[:page['next_text_offset']]
            return Response(answer())

    assert analyze(SessionWithTightGuidanceBudget(), 'key', 'model', alert, {}, sources) == report()


def test_final_answer_keeps_all_2000_remaining_output_tokens(tmp_path, alert, monkeypatch):
    import crashfix.analysis as module

    monkeypatch.setattr(module, 'MAX_OUTPUT_TOKENS', 4_000)
    first = inspection()
    first['usage'] = usage(output_tokens=2_000)
    final = answer()
    final['usage'] = usage(output_tokens=1_500)
    session = Session([first, final])
    assert analyze(session, 'key', 'model', alert, {}, Sources(tmp_path)) == report()
    body = session.calls[-1][1]['json']
    assert body['tool_choice'] == 'none'
    assert body['max_output_tokens'] == 2_000


def test_exhausted_input_budget_including_cached_tokens_stops_next_call(tmp_path, alert, monkeypatch):
    import crashfix.analysis as module
    monkeypatch.setattr(module, 'MAX_INPUT_TOKENS', 20_000)
    response = inspection()
    response['usage'] = usage(input_tokens=20_000, cached_tokens=20_000)
    session = Session([response])
    with pytest.raises(AnalysisError, match='token budget exhausted'):
        analyze(session, 'private-key', 'model', alert, {}, Sources(tmp_path))
    assert len(session.calls) == 1


def test_initial_context_that_exceeds_input_budget_is_not_sent(tmp_path, alert, monkeypatch):
    import crashfix.analysis as module

    monkeypatch.setattr(module, 'MAX_INPUT_TOKENS', 100)
    session = Session([])
    with pytest.raises(AnalysisError, match='input token budget'):
        analyze(session, 'key', 'model', alert, {}, Sources(tmp_path))
    assert not session.calls


def test_no_paid_follow_up_if_reported_context_does_not_fit_remaining_tokens(tmp_path, alert, monkeypatch):
    import crashfix.analysis as module

    monkeypatch.setattr(module, 'MAX_INPUT_TOKENS', 20_000)
    first = inspection()
    first['usage'] = usage(input_tokens=11_000, cached_tokens=10_000)
    session = Session([first])
    with pytest.raises(AnalysisError, match='input token budget'):
        analyze(session, 'key', 'model', alert, {}, Sources(tmp_path))
    assert len(session.calls) == 1


def test_low_remaining_output_budget_is_reserved_for_final_analysis(tmp_path, alert, monkeypatch):
    import crashfix.analysis as module
    monkeypatch.setattr(module, 'MAX_OUTPUT_TOKENS', 40)
    first = inspection()
    first['usage'] = usage(reasoning_tokens=20)
    session = Session([first, answer()])
    assert analyze(session, 'key', 'model', alert, {}, Sources(tmp_path)) == report()
    request = session.calls[-1][1]['json']
    assert request['tool_choice'] == 'none'
    assert request['max_output_tokens'] == 20


def test_tool_limit_preserves_collected_source_for_final_analysis(tmp_path, alert, monkeypatch):
    import crashfix.analysis as module
    monkeypatch.setattr(module, 'MAX_TOOLS', 1)
    sources = Sources(tmp_path)
    (tmp_path / TEST).unlink()
    session = Session([inspection(), answer()])
    assert analyze(session, 'key', 'model', alert, {}, sources) == report()
    body = session.calls[-1][1]['json']
    assert body['tool_choice'] == 'none'
    source, rejected = tool_results(body)
    assert 'class Counter {}' in json.loads(source['output'])['file']
    assert 'Tool budget' in json.loads(rejected['output'])['error']


def test_remaining_output_tokens_cap_next_request(tmp_path, alert, monkeypatch):
    import crashfix.analysis as module
    monkeypatch.setattr(module, 'MAX_OUTPUT_TOKENS', 50)
    session = Session([inspection(), answer()])
    assert analyze(session, 'key', 'model', alert, {}, Sources(tmp_path)) == report()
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

    monkeypatch.setattr(module, "MAX_INPUT_TOKENS", 20_000)
    first, final = inspection(), answer()
    first['usage'] = usage(input_tokens=9_000)
    final['usage'] = usage(input_tokens=11_500)
    session = Session([first, final])
    assert analyze(session, "key", "model", alert, {}, Sources(tmp_path)) == report()
    assert len(session.calls) == 2
