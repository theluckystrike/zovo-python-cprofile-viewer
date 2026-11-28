# Python Profile & Trace Viewer for VS Code

Inspect `.pstats`, `.prof`, `.pyspy` and `.pytrace` files locally with zero network calls. Runs 100% offline in Cursor, Windsurf, VSCodium, Trae, and VS Code.

Python `cProfile`, `pstats`, `py-spy` and `tracemalloc` dumps pack thousands of call counts, cumulative timings, folded stacks and memory allocations into dense tables or raw stack files that are hard to scan by hand. This extension parses Python CPU profiles, sampling stacks and memory traces statically in plain JavaScript without spawning Python or uploading production profiles to any external service.

![Python Profile & Trace Viewer showing hot Python functions, self time, call counts and findings](https://github.com/theluckystrike/zovo-python-cprofile-viewer/raw/HEAD/images/screenshot.png)

## What it opens

- Python `cProfile` and `pstats` text dumps and binary `.pstats`/`.prof` metadata (`*.pstats`, `*.prof`).
- `py-spy` folded stack captures and Speedscope JSON profiles (`*.pyspy`).
- `tracemalloc` memory allocation snapshots and diffs (`*.pytrace`).

## The free part

- Summary bar shows profile format, total duration or allocated memory, hotspot count, runtime/wait count and findings.
- Main table lists every parsed function, stack frame or memory site with module path, self time or size, call count and risk status.
- Hotspots & Functions view ranks the heaviest CPU functions and largest memory allocators.
- Runtime & Waits view highlights lock acquisitions, sleep calls, I/O polls and C-extension runtime entries.
- Findings view flags blocking functions above 25% CPU or 0.50 s self time, call storms above 100k calls or deep recursion, `eval`/`exec`/`pickle.loads` hot paths, GIL or lock contention, `tracemalloc` allocations above 10 MiB, leaked local home paths and embedded secret tokens.

## The Pro tools, with 1 free try

Pro adds the audit, diff and export steps. Generate a Markdown performance and security audit for one Python profile or a folder, compare two `.pstats`, `.pyspy` or `.pytrace` captures in Markdown, or export Markdown and CSV hotspot inventories locally. Your first try of each Pro tool is free. Zovo Pro is USD 19 once, and the team licence is USD 59.

## Why not plain text

Production Python profiles often expose internal virtual environment paths, credentials in frame strings and hundreds of noisy standard-library lines. Opening them in a local table viewer surfaces slow functions, call storms, lock contention and memory spikes right away while keeping every byte on your machine.

## More tools by Zovo

See full docs and install options at [vscode.zovo.one/extensions/zovo-python-cprofile-viewer/](https://vscode.zovo.one/extensions/zovo-python-cprofile-viewer/), browse Open VSX builds at [vscode.zovo.one/open-vsx/](https://vscode.zovo.one/open-vsx/), check team licensing at [vscode.zovo.one/enterprise/](https://vscode.zovo.one/enterprise/), or view [Zovo Pro](https://vscode.zovo.one/pro/).

## Related Offline Zovo Tools

- [pyproject.toml & Poetry Viewer](https://open-vsx.org/extension/zovo/zovo-pyproject-poetry-viewer)
- [Pytest & Tox Config Auditor](https://open-vsx.org/extension/zovo/zovo-pytest-tox-config-auditor)
- [Flame Graph Viewer](https://open-vsx.org/extension/zovo/zovo-flame-graph)
