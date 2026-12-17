from pathlib import Path

import pytest

from crashfix.draft import DraftError, DraftWorkspace
from crashfix.source import RepositorySources


SOURCE = 'koin/src/main/java/example/Counter.kt'
TEST = 'koin/src/test/java/example/CounterTest.java'
ORIGINAL = b'class Counter {\r\n    fun value() = 1\r\n}\r\n'


def source_file(root: Path, content: bytes = ORIGINAL) -> Path:
    path = root / SOURCE
    path.parent.mkdir(parents=True)
    path.write_bytes(content)
    return path


def edit(draft, path, old, new):
    return draft.apply('Edit', {'path': path, 'oldText': old, 'newText': new})


def write(draft, path, content):
    return draft.apply('Write', {'path': path, 'content': content})


def test_edit_builds_on_candidate_and_preserves_base_bytes(tmp_path):
    target = source_file(tmp_path)
    sources = RepositorySources(tmp_path, None)
    with DraftWorkspace(tmp_path) as draft:
        edit(draft, SOURCE, 'value() = 1', 'value() = 2')
        edit(draft, SOURCE, 'value() = 2', 'value() = 3')
        assert draft.has_edit(SOURCE)
        assert draft.read(SOURCE, 2, 9) == '2:     fun value() = 3\n3: }'
        with pytest.raises(DraftError, match='outside the source file'):
            draft.read(SOURCE, 4, 4)
        assert draft.collect() == [{'path': SOURCE, 'content': ORIGINAL.decode().replace('= 1', '= 3')}]
        assert sources.read('production', SOURCE, 2, 2, max_output_chars=None) == '2:     fun value() = 1'
    assert target.read_bytes() == ORIGINAL


def test_edit_requires_an_exact_unique_match_without_losing_draft(tmp_path):
    target = source_file(tmp_path, b'class Counter { val a = 1; val b = 1 }\n')
    with DraftWorkspace(tmp_path) as draft:
        edit(draft, SOURCE, 'class Counter', 'class SafeCounter')
        for old in ('= 1', '= 2'):
            with pytest.raises(DraftError, match='exactly once'):
                edit(draft, SOURCE, old, '= 3')
        assert draft.read(SOURCE, 1, 1) == '1: class SafeCounter { val a = 1; val b = 1 }'
    assert target.read_bytes() == b'class Counter { val a = 1; val b = 1 }\n'


def test_write_can_create_test_but_not_production_source(tmp_path):
    with DraftWorkspace(tmp_path) as draft:
        with pytest.raises(DraftError, match='existing source'):
            write(draft, SOURCE, 'class Counter {}')
        write(draft, TEST, 'class CounterTest {}\n')
        edit(draft, TEST, '{}', '{ void case1() {} }')
        assert draft.collect() == [{'path': TEST, 'content': 'class CounterTest { void case1() {} }\n'}]
        assert not (tmp_path / TEST).exists()


@pytest.mark.parametrize('path', [
    '/koin/src/test/java/CounterTest.kt', 'koin/src/test/java/../CounterTest.kt', 'koin/src//test/java/CounterTest.kt',
    'koin/src/test/java/.fixture/CounterTest.kt', 'koin/src/test/java/CounterTest.kts', 'koin/src/test/java/Bad\x00Test.kt',
    'koin/src/test/java/SeCrEtS/CounterTest.kt', 'business/src/main/java/example/Counter.kt',
    'koin/src/test/java/example/CounterRegression.kt', 'koin/src/test/java/example/CounterTest.kt\n',
    'koin/src/androidTest/java/example/CounterTest.java', 'koin/src/testDebug/java/example/CounterTest.java',
])
def test_disallowed_paths_are_rejected(tmp_path, path):
    with DraftWorkspace(tmp_path) as draft:
        with pytest.raises(DraftError, match='path|Kotlin/Java'):
            write(draft, path, 'class Counter {}')
        assert draft.collect() == []


@pytest.mark.parametrize('source_set', ['test', 'androidTest'])
@pytest.mark.parametrize('parent', ['', 'example/'])
def test_nested_test_path_cannot_be_edited_as_existing_source(tmp_path, source_set, parent):
    path = f'koin/src/main/java/{parent}src/{source_set}/CounterTest.java'
    target = tmp_path / path
    target.parent.mkdir(parents=True)
    text = 'class CounterTest {}'
    target.write_text(text)
    with DraftWorkspace(tmp_path) as draft:
        with pytest.raises(DraftError, match='Nested test source sets'):
            edit(draft, path, text, 'class CounterTest { void run() {} }')
        assert not draft.collect()


def test_symlinked_leaves_and_ancestors_are_rejected(tmp_path):
    root = tmp_path / 'base'
    root.mkdir()
    external = tmp_path / 'external'
    external.mkdir()
    external_file = source_file(external)
    production = root / SOURCE
    production.parent.mkdir(parents=True)
    production.symlink_to(external_file)
    test_directory = (root / TEST).parent
    test_directory.parent.mkdir(parents=True)
    test_directory.symlink_to(external, target_is_directory=True)
    with DraftWorkspace(root) as draft:
        with pytest.raises(DraftError, match='symlink'):
            edit(draft, SOURCE, '= 1', '= 2')
        with pytest.raises(DraftError, match='symlink'):
            write(draft, TEST, 'class CounterTest {}')
        assert draft.collect() == []
    assert external_file.read_bytes() == ORIGINAL
    assert not (external / Path(TEST).name).exists()


def test_noop_and_reverted_writes_do_not_qualify_as_patch_files(tmp_path):
    source_file(tmp_path)
    original = ORIGINAL.decode()
    with DraftWorkspace(tmp_path) as draft:
        write(draft, SOURCE, original)
        edit(draft, SOURCE, '= 1', '= 1')
        assert draft.collect() == []
        write(draft, SOURCE, 'class Changed\n')
        with pytest.raises(DraftError, match='Empty draft content'):
            write(draft, SOURCE, ' \n')
        with pytest.raises(DraftError, match='Empty draft content'):
            edit(draft, SOURCE, 'class Changed', '')
        assert draft.read(SOURCE, 1, 1) == '1: class Changed'
        write(draft, SOURCE, original)
        assert not draft.has_edit(SOURCE)
        assert draft.collect() == []


def test_edit_rejects_an_oversize_base_without_preventing_an_explicit_write(tmp_path):
    original = ('class Counter {}\n// ' + '가' * 86_000).encode()
    target = source_file(tmp_path, original)
    with DraftWorkspace(tmp_path) as draft:
        with pytest.raises(DraftError, match='bounded regular source'):
            edit(draft, SOURCE, 'Counter', 'Replacement')
        write(draft, SOURCE, 'class Replacement {}\n')
        edit(draft, SOURCE, 'Replacement', 'Counter')
        assert draft.collect() == [{'path': SOURCE, 'content': 'class Counter {}\n'}]
    assert target.read_bytes() == original


def test_final_content_size_is_measured_in_utf8_and_preserves_previous_draft(tmp_path):
    source_file(tmp_path)
    content = 'class Counter\n// ' + '가' * 66_650
    with DraftWorkspace(tmp_path) as draft:
        write(draft, SOURCE, content)
        with pytest.raises(DraftError, match='bounded|limit'):
            edit(draft, SOURCE, '// ', '// ' + '가' * 20)
        assert draft.collect() == [{'path': SOURCE, 'content': content}]


def test_feature_named_src_can_create_a_regression_test(tmp_path):
    path = 'feature/src/src/test/kotlin/example/CounterTests.kt'
    with DraftWorkspace(tmp_path) as draft:
        write(draft, path, 'class CounterTests {}')
        assert draft.collect() == [{'path': path, 'content': 'class CounterTests {}'}]
    assert not (tmp_path / path).exists()


def test_draft_cannot_change_a_baseline_test(tmp_path):
    baseline = tmp_path / TEST
    baseline.parent.mkdir(parents=True)
    baseline.write_text('class CounterTest {}')
    with DraftWorkspace(tmp_path) as draft:
        with pytest.raises(DraftError, match='Baseline tests are protected'):
            edit(draft, TEST, '{}', '{ void run() {} }')
        with pytest.raises(DraftError, match='Baseline tests are protected'):
            write(draft, TEST, 'class CounterTest { void run() {} }')
        assert not draft.collect()
    assert baseline.read_text() == 'class CounterTest {}'


def test_manifest_limits_actual_changes_and_sorts_by_path(tmp_path):
    source_file(tmp_path)
    paths = [f'koin/src/test/java/example/Counter{i:02d}Test.kt' for i in range(17)]
    with DraftWorkspace(tmp_path) as draft:
        for path in reversed(paths[:16]):
            write(draft, path, 'class CounterTest {}')
        write(draft, SOURCE, ORIGINAL.decode())
        with pytest.raises(DraftError, match='file count'):
            write(draft, paths[16], 'class CounterOverflowTest {}')
        assert [item['path'] for item in draft.collect()] == paths[:16]
