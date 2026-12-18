"""Load pinned OpenAI vocabularies without a cache or network access."""
import base64
import gzip
import hashlib
from functools import lru_cache
from pathlib import Path

import tiktoken

# Vocabulary and patterns from OpenAI tiktoken (see vocabulary/LICENSE).
# The digests bind the decompressed upstream encodings, not the gzip container.
_ENCODINGS = {
    'cl100k_base': (
        '223921b76ee99bde995b7ff738513eef100fb51d18c93597a113bcffe865b2a7',
        r"""'(?i:[sdmt]|ll|ve|re)|[^\r\n\p{L}\p{N}]?+\p{L}++|\p{N}{1,3}+| ?[^\s\p{L}\p{N}]++[\r\n]*+|\s++$|\s*[\r\n]|\s+(?!\S)|\s""",
    ),
    'o200k_base': (
        '446a9538cb6c348e3516120d7c08b09f57c36495e2acfffe59a5bf8b0cfb1a2d',
        '|'.join((
            r"""[^\r\n\p{L}\p{N}]?[\p{Lu}\p{Lt}\p{Lm}\p{Lo}\p{M}]*[\p{Ll}\p{Lm}\p{Lo}\p{M}]+(?i:'s|'t|'re|'ve|'m|'ll|'d)?""",
            r"""[^\r\n\p{L}\p{N}]?[\p{Lu}\p{Lt}\p{Lm}\p{Lo}\p{M}]+[\p{Ll}\p{Lm}\p{Lo}\p{M}]*(?i:'s|'t|'re|'ve|'m|'ll|'d)?""",
            r'\p{N}{1,3}', r' ?[^\s\p{L}\p{N}]+[\r\n/]*', r'\s*[\r\n]+', r'\s+(?!\S)', r'\s+',
        )),
    ),
}


@lru_cache(maxsize=len(_ENCODINGS))
def _load(name):
    digest, pattern = _ENCODINGS[name]
    path = Path(__file__).with_name('vocabulary') / f'{name}.tiktoken.gz'
    data = gzip.decompress(path.read_bytes())
    if hashlib.sha256(data).hexdigest() != digest:
        raise ValueError(f'Bundled tokenizer vocabulary hash mismatch: {name}')
    return tiktoken.Encoding(
        name=name, pat_str=pattern, special_tokens={},
        mergeable_ranks={base64.b64decode(token): int(rank)
                         for token, rank in map(bytes.split, data.splitlines())},
    )


def analysis_encoding(model):
    try:
        name = tiktoken.encoding_name_for_model(model)
    except KeyError:
        name = 'o200k_base'  # Responses aliases can precede tokenizer releases.
    return _load(name if name in _ENCODINGS else 'o200k_base')
