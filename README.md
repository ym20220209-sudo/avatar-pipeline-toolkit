# Avatar Pipeline Toolkit

Three small, standalone command-line tools for digital avatar and animation pipeline developers: checking asset deliveries and
summarizing measured latency. No installation or third-party Python packages
are needed. These are general-purpose utilities, not a character renderer,
AI service, or production benchmark.

Requirements: Python 3.9+.

## 1. File integrity checks

Create and verify a sorted JSON manifest of SHA-256 digests:

```sh
python sha_manifest.py create ./assets ./manifest.json
python sha_manifest.py verify ./assets ./manifest.json
```

Only regular files are recorded. The output manifest is replaced atomically in its physical parent directory. Directory and file symlinks and Windows reparse points (including junctions) are skipped; verification rejects absolute paths, path traversal, links, nonportable file names, duplicate manifest keys and invalid digests. Input trees and the manifest's parent must be physical directories. A manifest inside the asset directory is excluded from its own
inventory. Verification reports missing or changed **listed** files and exits
nonzero on a mismatch. New, unlisted files are not checked. A checksum
provides integrity, not proof of authorship or authenticity. Do not use this
tool as a security sandbox when an adversary can change files concurrently.

## 2. PNG header inventory

```sh
python png_inventory.py ./assets
```

Prints a JSON array of PNG paths, dimensions, bit depth, color type, interlace,
and whether the format includes an explicit alpha channel. Recurses without following symlinks or Windows reparse points. Malformed or invalid IHDR headers produce error records
and a nonzero exit status.

For a consistent set of RGBA layer headers, use:

```sh
python png_inventory.py ./assets --require-alpha --size 1024x1024
```

This fails if a found PNG header lacks explicit alpha or has different dimensions; an empty inventory also fails when a check is requested.

The tool validates only the PNG signature, IHDR fields and IHDR CRC. It
does **not** decode pixel data or validate the rest of the file. The alpha
flag does not establish that any pixel is transparent; palette or RGB/gray
transparency supplied by a separate tRNS chunk is not scanned.

## 3. Latency summary

```sh
python latency_stats.py events.jsonl
```

Each JSON Lines record contains a numeric, finite, nonnegative
`duration_ms`. The example values below are synthetic, not a measured
benchmark:

```jsonl
{"duration_ms": 19.5}
{"duration_ms": 23}
{"duration_ms": 58.2}
```

The tool reports valid, invalid and blank line counts; min, max, p50 and p95
(milliseconds). Percentiles use nearest rank: item ceil(p * n / 100) from
the sorted sample, counting from one. Blank lines are skipped. Invalid
records are counted; a nonzero exit code signals invalid or empty input
while valid observations are still summarized. Use `-` instead of a file
name to read from stdin.

## Self-test

```sh
python -m unittest -v tests
```

The tests exercise real CLI invocations on temporary synthetic inputs:
manifest round-trip and tamper/missing-file detection, traversal and symlink
handling (where OS supports symlinks), PNG header and CRC checks, and latency
percentiles and invalid data.

All tools are local/offline by design; no network requests, telemetry, or API keys. Both file tools use physical directory and canonical root checks; they are not protection against an adversary who can concurrently change the filesystem. Do not publish your input assets, manifests or event logs if they
contain private information.

## Verification status

Validated on Windows with Python 3.12.16: 15 tests collected, 12 passed, and 3 skipped because symbolic-link creation was unavailable. The actual Windows directory-junction test passed. This is a utility self-test using synthetic fixtures, not a product benchmark. The hardened revision has not yet been tested on Linux or macOS.

## About this repository

This is an independent, AI-assisted developer experiment. It contains no proprietary engine, models, client assets, credentials, or production benchmark. It is released under the MIT license.

For technical questions, improvements or digital-body integration enquiries, open a GitHub issue (do not attach private assets or logs). For commercial inquiries: embodiedai.studio@gmail.com.
