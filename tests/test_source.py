from __future__ import annotations

import json
from pathlib import Path

import pytest

from crashfix.source import MAX_FILE_BYTES, MAX_SEARCH_RESULTS, RepositorySources, SourceError, model_event


PACKAGE = "in.koreatech.koin.feature"
PATH = "feature/src/main/java/in/koreatech/koin/feature/Foo.kt"
CODE = """package `in`.koreatech.koin.feature

class Foo {
    fun execute() {
        val request = \"original\"
        val answer = request.length
        check(answer > 0)
        println(answer)
    }
}
"""


def put(root: Path, path: str = PATH, content: str = CODE) -> Path:
    target = root / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")
    return target


def frame(**changes):
    values = {"file": "Foo.kt", "line": "6", "symbol": f"{PACKAGE}.Foo.execute",
              "owner": "DEVELOPER", "blamed": True}
    values.update(changes)
    return values


def crash(*frames):
    return {"exceptions": [{"type": "IllegalStateException", "frames": list(frames)}]}


def snapshots(tmp_path):
    production, release = tmp_path / "production", tmp_path / "release"
    production.mkdir()
    release.mkdir()
    return production, release


def candidate(trace, index=0):
    return trace["frames"][index]["candidates"][0]


def test_package_and_symbol_disambiguate_same_filename_and_backtick_package(tmp_path):
    production, release = snapshots(tmp_path)
    put(production)
    put(release)
    put(release, "other/Foo.kt", CODE.replace(PACKAGE, "in.koreatech.other").replace("`in`.koreatech.koin.feature", "other.wrong"))
    put(production, "other/Foo.kt", "package other.wrong\nclass Foo { fun execute() {} }\n")
    result = RepositorySources(production, release).trace(crash(frame()))
    chosen = candidate(result)
    assert len(result["frames"][0]["candidates"]) == 1
    assert chosen["path"] == PATH
    assert chosen["package"] == PACKAGE
    assert chosen["checkout"] == "release"
    assert chosen["line"] == 6
    assert "6:         val answer = request.length" in chosen["context"]
    assert chosen["production_counterparts"][0]["checkout"] == "production"
    json.dumps(result)


def test_prefix_package_collision_does_not_match_wrong_owner(tmp_path):
    production, release = snapshots(tmp_path)
    put(production)
    put(release)
    put(release, "wrong/Foo.kt", "package `in`.koreatech.koin\nclass Foo { fun execute() {} }\n")
    result = RepositorySources(production, release).trace(crash(frame()))
    assert [item["path"] for item in result["frames"][0]["candidates"]] == [PATH]


def test_same_package_source_sets_remain_explicitly_ambiguous(tmp_path):
    production, release = snapshots(tmp_path)
    put(release)
    put(release, "feature/src/debug/java/Foo.kt")
    result = RepositorySources(production, release).trace(crash(frame()))
    assert len(result["frames"][0]["candidates"]) == 2
    assert "source_ambiguous" in result["frames"][0]["notes"]
    assert "ambiguity" in result["note_definitions"]["source_ambiguous"]


def test_explicit_source_suffix_can_disambiguate_duplicate_source_sets(tmp_path):
    production, release = snapshots(tmp_path)
    put(release)
    put(release, "feature/src/debug/java/Foo.kt")
    result = RepositorySources(production, release).trace(crash(frame(file="/old/machine/" + PATH)))
    assert [item["path"] for item in result["frames"][0]["candidates"]] == [PATH]


def test_release_line_and_current_counterpart_have_separate_numbered_contexts(tmp_path):
    production, release = snapshots(tmp_path)
    put(release)
    put(production, content="// newly inserted production line\n" * 4 + CODE)
    result = RepositorySources(production, release).trace(crash(frame()))
    release_candidate = candidate(result)
    current = release_candidate["production_counterparts"][0]
    assert release_candidate["line"] == 6
    assert current["line"] == 10
    assert current["line_mapping"] == "unique_unchanged_release_context"
    assert "6:         val answer = request.length" in release_candidate["context"]
    assert "10:         val answer = request.length" in current["context"]


def test_changed_current_source_never_blindly_reuses_release_line(tmp_path):
    production, release = snapshots(tmp_path)
    put(release)
    changed = """package `in`.koreatech.koin.feature

// a different implementation
class Foo {
    fun execute() {
        println("new behavior")
    }
}
"""
    put(production, content=changed)
    result = RepositorySources(production, release).trace(crash(frame()))
    current = candidate(result)["production_counterparts"][0]
    assert current["line"] is None
    assert current["line_mapping"] == "changed_source_no_frame_line_mapping"
    assert current["symbol_locations"]
    assert "new behavior" in current["context"]


def test_repeated_release_context_does_not_claim_a_unique_current_line(tmp_path):
    production, release = snapshots(tmp_path)
    put(release)
    put(production, content=CODE + "\n" + CODE)
    current = candidate(RepositorySources(production, release).trace(crash(frame())))["production_counterparts"][0]
    assert current["line"] is None


@pytest.mark.parametrize("line", ["0", "-1", "999", "NaN", None, True])
def test_invalid_or_stale_release_line_is_not_a_confirmed_location(tmp_path, line):
    production, release = snapshots(tmp_path)
    put(production)
    put(release)
    item = candidate(RepositorySources(production, release).trace(crash(frame(line=line))))
    assert item["line"] is None
    assert "invalid_release_line" in item["notes"]
    assert item["production_counterparts"][0]["line"] is None


def test_no_release_provides_unconfirmed_symbol_context_not_stale_frame_line(tmp_path):
    production = tmp_path / "production"
    put(production)
    result = RepositorySources(production, None).trace(crash(frame(line="999")))
    item = candidate(result)
    assert item["checkout"] == "production"
    assert item["line"] is None
    assert item["reported_line"] == 999
    assert item["symbol_locations"]
    assert any("No release snapshot" in note for note in result["notes"])


def test_missing_release_file_can_investigate_production_without_claiming_mapping(tmp_path):
    production, release = snapshots(tmp_path)
    put(production)
    result = RepositorySources(production, release).trace(crash(frame()))
    assert candidate(result)["checkout"] == "production"
    assert candidate(result)["line"] is None
    assert "release_unavailable" in result["frames"][0]["notes"]
    assert "Release source is unavailable" in result["note_definitions"]["release_unavailable"]


def test_missing_app_source_is_information_not_a_policy_halt(tmp_path):
    production, release = snapshots(tmp_path)
    result = RepositorySources(production, release).trace(crash(frame(file="Missing.kt")))
    assert result["frames"][0]["candidates"] == []
    assert result["frames"][0]["notes"] == ["source_missing", "release_unavailable"]
    assert "missing/generated/obfuscated or external" in result["note_definitions"]["source_missing"]


def test_all_exceptions_and_threads_preserved_and_developer_frames_prioritized(tmp_path):
    production = tmp_path / "production"
    put(production)
    event = {"exceptions": [{"frames": [frame(owner="VENDOR", blamed=False, symbol="vendor.Foo.run")]},
                            {"frames": [frame(blamed=False)]}],
             "threads": [{"frames": [frame(blamed=True)]}, {"frames": [frame(file="Missing.kt")]}],
             "errors": [{"frames": [frame()]}], "blameFrame": frame()}
    result = RepositorySources(production, None).trace(event)
    assert len(result["frames"]) == 4
    assert result["frames"][0]["origins"] == [
        "blameFrame", "threads[0].frames[0]", "errors[0].frames[0]",
    ]
    assert {origin for item in result["frames"] for origin in item["origins"]} == {
        "blameFrame", "exceptions[0].frames[0]", "exceptions[1].frames[0]",
        "threads[0].frames[0]", "threads[1].frames[0]", "errors[0].frames[0]",
    }
    assert all("origin" not in item for item in result["frames"])
    assert any("not proof of root cause" in note for note in result["notes"])


def test_java_and_kotlin_top_level_or_nested_symbols_are_supported(tmp_path):
    production, release = snapshots(tmp_path)
    put(release, "java/Worker.java", "package com.example;\npublic class Worker {\n public void work() {}\n}\n")
    put(release, "kotlin/Helpers.kt", "package com.example\nfun helper() = Unit\n")
    result = RepositorySources(production, release).trace(crash(
        frame(file="Worker.java", symbol="com.example.Worker$Inner.work", line="3"),
        frame(file="Helpers.kt", symbol="com.example.HelpersKt.helper", line="2"),
    ))
    assert [item["candidates"][0]["path"] for item in result["frames"]] == ["java/Worker.java", "kotlin/Helpers.kt"]


def test_symbol_can_find_source_when_frame_filename_missing(tmp_path):
    production = tmp_path / "production"
    put(production)
    result = RepositorySources(production, None).trace(crash(frame(file="")))
    assert candidate(result)["path"] == PATH


def test_numbered_read_and_literal_caller_search(tmp_path):
    production = tmp_path / "production"
    put(production)
    put(production, "app/Caller.kt", "package caller\nfun call(foo: Foo) = foo.execute()\n// a.*b\n")
    sources = RepositorySources(production, None)
    assert sources.read("production", PATH, 3, 4) == "3: class Foo {\n4:     fun execute() {"
    assert sources.search("production", "foo.execute()") == [{"path": "app/Caller.kt", "line": 2, "text": "fun call(foo: Foo) = foo.execute()"}]
    assert sources.search("production", "a.*b")[0]["text"] == "// a.*b"
    assert sources.search("production", "a.+b") == []
    assert PATH in sources.list_files("production")


@pytest.mark.parametrize("path", [
    "../secret.txt", "/etc/passwd", "a/../../secret.txt", "a//Foo.kt", "./Foo.kt",
    "a\\Foo.kt", "C:/secrets.txt", ".git/config", ".github/../secret.txt", "bad\x00.kt",
    ".env", ".env.production", "credentials.json", "secrets.yml", ".aws/config",
    "service-account.json", "app/key.properties", "app/local.properties", "gradle.properties",
    "private.pem", "private.jks", "google-services.json",
])
def test_read_rejects_unsafe_or_credential_paths(tmp_path, path):
    production = tmp_path / "production"
    production.mkdir()
    with pytest.raises(SourceError):
        RepositorySources(production, None).read("production", path)


def test_search_and_enumeration_never_expose_credentials_git_or_symlinks(tmp_path):
    production = tmp_path / "production"
    put(production, "allowed.kt", "// searchable\n")
    outside = put(tmp_path, "outside/External.kt", "// searchable private\n")
    put(production, ".git/config", "searchable secret\n")
    put(production, "credentials.json", '{"searchable": "secret"}')
    put(production, ".env.production", "searchable=secret\n")
    (production / "Link.kt").symlink_to(outside)
    (production / "linked").symlink_to(outside.parent, target_is_directory=True)
    sources = RepositorySources(production, None)
    assert sources.search("production", "searchable") == [{"path": "allowed.kt", "line": 1, "text": "// searchable"}]
    assert sources.list_files("production") == ["allowed.kt"]
    with pytest.raises(SourceError):
        sources.read("production", "Link.kt")
    with pytest.raises(SourceError):
        sources.read("production", "linked/External.kt")


def test_trace_does_not_follow_source_symlink(tmp_path):
    production = tmp_path / "production"
    production.mkdir()
    target = put(tmp_path, "outside/Foo.kt")
    (production / "Foo.kt").symlink_to(target)
    assert RepositorySources(production, None).trace(crash(frame()))["frames"][0]["candidates"] == []


def test_symlink_snapshot_root_rejected(tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    link = tmp_path / "linked"
    link.symlink_to(root, target_is_directory=True)
    with pytest.raises(SourceError):
        RepositorySources(link, None)


@pytest.mark.parametrize("checkout", ["other", "../production", "release"])
def test_unknown_or_missing_checkout_rejected(tmp_path, checkout):
    production = tmp_path / "production"
    put(production)
    sources = RepositorySources(production, None)
    with pytest.raises(SourceError):
        sources.read(checkout, PATH)
    with pytest.raises(SourceError):
        sources.search(checkout, "Foo")


@pytest.mark.parametrize("start,end", [(0, 3), (3, 2), (1, 241), (True, 3), (1.5, 3), (999, 1000)])
def test_read_bounds_are_checked(tmp_path, start, end):
    production = tmp_path / "production"
    put(production)
    with pytest.raises(SourceError):
        RepositorySources(production, None).read("production", PATH, start, end)


@pytest.mark.parametrize("query", ["", "  ", "a" * 257, None])
def test_empty_or_unbounded_search_rejected(tmp_path, query):
    production = tmp_path / "production"
    put(production)
    with pytest.raises(SourceError):
        RepositorySources(production, None).search("production", query)


def test_binary_oversized_and_special_files_are_not_readable(tmp_path):
    production = tmp_path / "production"
    production.mkdir()
    (production / "Binary.kt").write_bytes(b"binary\x00data")
    (production / "Huge.kt").write_text("x" * (MAX_FILE_BYTES + 1))
    (production / "Unknown.bin").write_text("not source")
    sources = RepositorySources(production, None)
    for name in ("Binary.kt", "Huge.kt", "Unknown.bin"):
        with pytest.raises(SourceError):
            sources.read("production", name)
    assert sources.search("production", "binary") == []


def test_search_result_and_text_sizes_are_bounded(tmp_path):
    production = tmp_path / "production"
    put(production, "many.kt", ("needle " + "x" * 600 + "\n") * 120)
    result = RepositorySources(production, None).search("production", "needle")
    assert len(result) == MAX_SEARCH_RESULTS
    assert all(len(item["text"]) <= 500 for item in result)


def test_qualified_symbol_rejects_packageless_and_wrong_class_collisions(tmp_path):
    production, release = snapshots(tmp_path)
    put(release)
    put(release, "packageless/Foo.kt", "class Foo { fun execute() {} }\n")
    put(release, "wrongclass/Foo.kt", "package `in`.koreatech.koin.feature\nclass Different { fun execute() {} }\n")
    result = RepositorySources(production, release).trace(crash(frame()))
    assert [item["path"] for item in result["frames"][0]["candidates"]] == [PATH]


def test_enumeration_does_not_authorize_a_later_file_symlink(tmp_path):
    production = tmp_path / "production"
    target = put(production)
    outside = put(tmp_path, "private/External.kt", "// private source\n")
    sources = RepositorySources(production, None)
    assert PATH in sources.list_files("production")
    target.unlink()
    target.symlink_to(outside)
    with pytest.raises(SourceError):
        sources.read("production", PATH)


def test_binary_reads_consume_search_byte_budget(tmp_path, monkeypatch):
    import crashfix.source as source

    production = tmp_path / "production"
    production.mkdir()
    (production / "a.kt").write_bytes(b"1234567\x00")
    put(production, "z.kt", "needle\n")
    monkeypatch.setattr(source, "MAX_SEARCH_BYTES", 8)
    assert RepositorySources(production, None).search("production", "needle") == []


def test_malformed_unbounded_frame_line_is_not_parsed_as_an_integer(tmp_path):
    production = tmp_path / "production"
    put(production)
    result = RepositorySources(production, None).trace(crash(frame(line="9" * 5000)))
    assert candidate(result)["reported_line"] is None


def test_trace_lookup_bound_preserves_all_frame_records(tmp_path, monkeypatch):
    import crashfix.source as source

    production = tmp_path / "production"
    put(production)
    monkeypatch.setattr(source, "MAX_TRACE_LOOKUPS", 2)
    frames = [frame(file=f"Missing{index}.kt") for index in range(5)]
    result = RepositorySources(production, None).trace(crash(*frames, *frames))
    assert len(result["frames"]) == 5
    assert all(item["notes"] == ["lookup_limit"] for item in result["frames"][2:])
    assert all(len(item["origins"]) == 2 for item in result["frames"])
    assert "lookup limit" in result["note_definitions"]["lookup_limit"]
    assert json.dumps(result).count("inspect this frame with read/search") == 1


def test_read_existing_maestro_navigation_without_exposing_hidden_credentials(tmp_path):
    production = tmp_path / "production"
    flow = ".maestro/common/launch_home.yaml"
    put(production, flow, "appId: in.koreatech.koin\n---\n- tapOn: 홈\n")
    put(production, ".maestro/.env", "USER_PASSWORD=private")
    sources = RepositorySources(production, None)
    assert "tapOn: 홈" in sources.read("production", flow)
    assert flow in sources.list_files("production")
    assert ".maestro/.env" not in sources.list_files("production")
    with pytest.raises(SourceError):
        sources.read("production", ".maestro/.env")


def test_only_exact_frame_data_coalesces_without_spending_extra_context(tmp_path, monkeypatch):
    import crashfix.source as source

    production, release = snapshots(tmp_path)
    put(production)
    put(release)
    monkeypatch.setattr(source, "MAX_TRACE_CONTEXTS", 2)
    original = frame()
    reordered = dict(reversed(list(original.items())))
    result = RepositorySources(production, release).trace(crash(
        original, reordered, frame(line=6), frame(blamed=False),
        frame(registers={"pc": "0x1234"}), frame(line="7"),
    ))
    assert len(result["frames"]) == 5
    assert result["frames"][0]["origins"] == ["exceptions[0].frames[0]", "exceptions[0].frames[1]"]
    assert result["frames"][0]["frame"] == original
    assert result["limits"]["contextualized_frames"] == 2
    assert [item["frame"]["line"] for item in result["frames"][:2]] == ["6", 6]
    assert all(item["candidates"] for item in result["frames"][:2])
    assert all(item["notes"] == ["lookup_limit"] for item in result["frames"][2:])
    assert any(item["frame"].get("registers") == {"pc": "0x1234"} for item in result["frames"])


def test_complex_repeated_stack_keeps_complete_origins_and_mapping_without_repeated_context(tmp_path):
    production, release = snapshots(tmp_path)
    put(release)
    put(production, content="// newly inserted production line\n" * 4 + CODE)
    developer = [frame(line=str(line), blamed=line == 6) for line in range(1, 9)]
    vendor = [
        frame(file=f"Paging{index}.kt", line=str(index + 12),
              symbol=f"androidx.paging.internal.Paging{index}$collect$1.invokeSuspend",
              owner="VENDOR", blamed=False)
        for index in range(72)
    ]
    stack = developer + vendor
    event = {
        "blameFrame": developer[5],
        "exceptions": [{"type": "java.lang.OutOfMemoryError", "frames": stack},
                       {"type": "java.lang.OutOfMemoryError", "frames": stack}],
        "threads": [{"name": "main", "blamed": True, "frames": stack},
                    {"name": "DefaultDispatcher-worker-1", "frames": stack}],
    }
    serialize = lambda value: json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    original_event = serialize(event)
    result = RepositorySources(production, release).trace(event)
    single = RepositorySources(production, release).trace(crash(*stack))
    assert serialize(event) == original_event
    assert len(result["frames"]) == len(stack) == 80
    assert result["frames"][0]["origins"][0] == "blameFrame"
    assert sum(len(item["origins"]) for item in result["frames"]) == 321
    by_frame = {json.dumps(item["frame"], sort_keys=True): item for item in result["frames"]}
    assert len(by_frame) == 80
    expected_origins = {key: set() for key in by_frame}
    expected_origins[json.dumps(event["blameFrame"], sort_keys=True)].add("blameFrame")
    for collection in ("exceptions", "threads"):
        for group_index, group in enumerate(event[collection]):
            for frame_index, raw_frame in enumerate(group["frames"]):
                expected_origins[json.dumps(raw_frame, sort_keys=True)].add(
                    f"{collection}[{group_index}].frames[{frame_index}]"
                )
    for key, item in by_frame.items():
        assert set(item["origins"]) == expected_origins[key]
        assert len(item["origins"]) == len(expected_origins[key])
    for item in single["frames"]:
        compacted = by_frame[json.dumps(item["frame"], sort_keys=True)]
        assert compacted["candidates"] == item["candidates"]
        assert compacted["notes"] == item["notes"]
    for raw_frame in developer:
        mapped = by_frame[json.dumps(raw_frame, sort_keys=True)]["candidates"][0]
        assert mapped["path"] == PATH
        assert mapped["line"] == int(raw_frame["line"])
        assert mapped["production_counterparts"][0]["line"] == int(raw_frame["line"]) + 4
        assert mapped["production_counterparts"][0]["line_mapping"] == "unique_unchanged_release_context"
        assert "val answer = request.length" in mapped["context"]
    assert result["limits"]["contextualized_frames"] == 8
    assert result["note_definitions"] == {
        "source_missing": result["note_definitions"]["source_missing"],
        "release_unavailable": result["note_definitions"]["release_unavailable"],
    }
    assert serialize(result).count("No compatible Kotlin/Java source found") == 1
    # Each repeated occurrence adds only its exact origin, not frame/source text.
    growth = len(serialize(result).encode()) - len(serialize(single).encode())
    assert growth < 10_000
    expanded = dict(result, frames=[
        dict(item, origins=[origin]) for item in result["frames"] for origin in item["origins"]
    ])
    request = {"event": event, "source_map": result}
    repeated_request = {"event": event, "source_map": expanded}
    assert len(serialize(request)) < len(serialize(repeated_request)) * 0.65


def test_compacted_trace_keeps_read_and_context_limits_without_losing_mapping(tmp_path, monkeypatch):
    import crashfix.source as source

    production, release = snapshots(tmp_path)
    put(production)
    put(release)
    monkeypatch.setattr(source, "MAX_TRACE_READ_BYTES", 2 * len(CODE.encode()))
    monkeypatch.setattr(source, "MAX_TRACE_CHARS", 1)
    sources = RepositorySources(production, release)
    original_load = sources._load
    reads = []

    def load(checkout, path, *, byte_budget=None):
        text = original_load(checkout, path, byte_budget=byte_budget)
        reads.append((checkout, path, len(text.encode())))
        return text

    monkeypatch.setattr(sources, "_load", load)
    result = sources.trace(crash(frame(), frame(), frame(line="7")))
    assert reads == [("release", PATH, len(CODE.encode())),
                     ("production", PATH, len(CODE.encode()))]
    assert len(result["frames"]) == 2
    assert result["frames"][0]["origins"] == ["exceptions[0].frames[0]", "exceptions[0].frames[1]"]
    mapped = candidate(result)
    assert mapped["line"] == mapped["production_counterparts"][0]["line"] == 6
    assert mapped["context"] == mapped["production_counterparts"][0]["context"] == ""
    assert sum("context character limit" in note for note in result["notes"]) == 1
    assert result["frames"][1]["candidates"] == []
    assert "source_bytes_exhausted" in result["frames"][1]["notes"]
    assert json.dumps(result).count("Source candidate byte budget exhausted") == 1


def test_model_stack_references_round_trip_every_native_fact_and_order(tmp_path):
    production, release = snapshots(tmp_path)
    put(production)
    put(release)
    stack = [frame(), frame(line=7), frame(line="7"), frame(registers={"pc": "0x1234"})]
    event = {
        "blameFrame": stack[1],
        "exceptions": [{"type": "OutOfMemoryError", "message": "allocation failed", "frames": stack}],
        "threads": [{"name": "main", "blamed": True, "frames": stack},
                    {"name": "worker", "frames": list(reversed(stack))},
                    {"name": "empty", "frames": []}, {"name": "partial", "frames": [None, stack[0]]}],
        "errors": [{"code": "native", "frames": stack}],
        "breadcrumbs": [{"title": "compact", "params": {"promotion_id": "books"}}],
        "customKeys": {"pane": "compact"},
    }
    before = json.dumps(event)
    trace = RepositorySources(production, release).trace(event)
    projected = model_event(event, trace)
    assert projected["exceptions"][0]["frames"]["$frame_refs"] == [
        next(index for index, entry in enumerate(trace["frames"]) if entry["frame"] == value)
        for value in stack
    ]
    restored = json.loads(json.dumps(projected))
    restored["blameFrame"] = trace["frames"][restored["blameFrame"]["$frame_ref"]]["frame"]
    for collection in ("exceptions", "threads", "errors"):
        for group in restored[collection]:
            reference = group.get("frames")
            if isinstance(reference, dict) and "$frame_refs" in reference:
                group["frames"] = [trace["frames"][index]["frame"] for index in reference["$frame_refs"]]
    assert restored == event
    assert json.dumps(event) == before
