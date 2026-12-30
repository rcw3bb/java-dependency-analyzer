## Purpose

This repo is **Java Dependency Analyzer** (v1.6.1), a Python CLI tool that inspects Java dependency hierarchies. Built with Python ^3.14 and managed via Poetry 2.1.1 using PEP 621 config (`pyproject.toml`). Author: Ron Webb <ron@ronella.xyz>; main package: `java_dependency_analyzer`.

- Install deps: `poetry install`
- Run tests + coverage: `poetry run pytest --cov=java_dependency_analyzer tests --cov-report html`
- Format + lint: `poetry run black java_dependency_analyzer; poetry run pylint java_dependency_analyzer`

The linter must always score **10/10**. Minimum test coverage is **80%**.

## Tree

- `java_dependency_analyzer/` — main package; all new modules go here
- `java_dependency_analyzer/util/` — utility sub-package (includes `group_mapping.py` for `--group-mapping` files and `logging_group.py` for the Click logging group)
- `java_dependency_analyzer/models/` — data model sub-package
- `java_dependency_analyzer/parsers/` — parser sub-package
- `java_dependency_analyzer/resolvers/` — resolver sub-package
- `java_dependency_analyzer/scanners/` — vulnerability scanner sub-package
- `java_dependency_analyzer/cache/` — SQLite cache sub-package
- `java_dependency_analyzer/reporters/` — report writer sub-package
- `java_dependency_analyzer/reporters/templates/` — Jinja2 HTML report templates
- `java_dependency_analyzer/logging.ini` — logging config (FileHandler only; rich owns console); bundled in the wheel
- `java_dependency_analyzer/cli.py` — Click CLI entry point (`jda` group with `gradle` and `maven` subcommands)
- `tests/` — test package mirroring the main package structure; all tests go here
- `tests/conftest.py` — global pytest fixtures; activates `httpx_mock` for every test to block all real HTTP calls
- `tests/util/test_logger.py` — tests for `util/logger.py` (JDA_CONFIG_DIR logic, RichHandler idempotency)
- `tests/util/test_group_mapping.py` — tests for `util/group_mapping.py`
- `tests/fixtures/` — sample fixture files for parsers and CLI tests
- `pyproject.toml` — Poetry PEP 621 project config; use `poetry add` / `poetry add --dev`; `include` points to `java_dependency_analyzer/logging.ini`
- `LICENSE` — MIT License
- `logging.ini` — logging config (FileHandler + StreamHandler); log file: `java_dependency_analyzer.log`
- `.pylintrc` — Pylint config based on rcw3bb's gist
- `.gitignore` — excludes IDE files, `__pycache__`, `.env`, log files, `htmlcov/`; preserves `poetry.lock`
- `.gitattributes` — enforces LF line endings for non-Windows files
- `.github/workflows/publish.yml` — on push to `main`: runs tests, then builds and publishes to PyPI with `poetry publish --build` (needs the `PYPI_TOKEN` secret)
- `.github/workflows/run-tests.yml` — on every push and pull request: runs pylint and pytest with coverage, then uploads the coverage report
- `CHANGELOG.md` — follows Keep a Changelog format; update on every release
- `README.md` — project overview, requirements, setup, and usage
- `poetry.toml` — Poetry local config; enables in-project virtualenv creation
- `poetry.lock` — locked dependency versions; must be committed

## Rules

- Before adding a dependency, use `poetry add <pkg>`; for dev deps use `poetry add --dev <pkg>`
- Place all new modules in `java_dependency_analyzer/`; all new tests in `tests/` mirroring the source structure
- Name test files `test_*.py`; mirror the sub-package structure inside `tests/`
- Use relative imports within `java_dependency_analyzer/`
- Follow SOLID and DRY; prefer composition over inheritance; use dependency injection where applicable
- Every module, class, and method must have a docstring, type hints, `:author: Ron Webb` and `:since: 1.0.0`
- For version > 1.0.0, add `:author:` and `:since:` only to new methods/classes in existing modules
- Use `snake_case` for methods/variables, `PascalCase` for classes, `UPPER_CASE` for constants
- Prefix private/protected members with `_`; decompose large methods into smaller private methods
- Use `collections.abc` instead of deprecated `typing` types; add inline comments only when non-obvious
- For logging in any module, call `setup_logger(__name__)` from `java_dependency_analyzer.util.logger`
- For environment variables, use `python-dotenv`; never hardcode secrets
- Never modify `.pylintrc` without approval; linter score must remain 10/10
- When creating or discovering new files, update the Tree section above
- On every version bump: the version in `pyproject.toml`, the title of `README.md`, the first entry in `CHANGELOG.md` and the version in the Purpose section of `AGENTS.md` must all match; the `report.html` footer version is rendered from `java_dependency_analyzer.__version__`

## Note-taking

- After each task, log any correction, preference, or pattern learned.
- Write to the matching docs file's "Session learnings" section; if none fits, add to Rules above. One dated line, plain language.
  e.g. `Pylint C0114 triggers when module docstring is missing the blank line after triple-quote (learned 4/3)`
- 3+ related notes on a topic → create a new `docs/` context file, move notes there, update the Tree. Keep this file under 100 lines.

## Session learnings
- When using `replace_string_in_file` at the end of a test file, always read past the apparent last line (e.g., `endLine=200`) to confirm there are no assertions beyond the visible boundary, or orphaned lines from a partially-matched `oldString` will be silently appended (learned 2026-04-18).
- Existing tests with short-form Gradle section headers (e.g., `"runtimeClasspath\n"`) break after adding `_SECTION_HEADER_RE`; update them to full-description headers like `"runtimeClasspath - Runtime classpath of source set 'main'.\n"` (learned 2026-04-18).
- When a single dependency can appear under multiple scopes in the flattened tree, compute per-scope aggregations in `HtmlReporter._compute_vuln_scopes()` and pass the dict to the Jinja2 template; do not pollute `ScanResult` model with display logic (learned 2026-04-18).
- `logging.ini` is now inside `java_dependency_analyzer/` (not the repo root); the `[tool.poetry] include` path must match (learned 2026-04-20).
- `logging.ini` bundled in the package should have **only** `fileHandler` — `RichHandler` added programmatically in `util/logger.py` owns all console output (learned 2026-04-20).
- When `JDA_CONFIG_DIR` is not set, `setup_logger` loads the bundled `logging.ini` directly from the package via `importlib.resources`; no cwd walk-up (learned 2026-04-21).
- When adding a 5th positional param to a function that previously had 4, add `# pylint: disable=too-many-positional-arguments,too-many-arguments` on the `def` line (consistent with earlier note, confirmed 2026-04-20).
- The Maven Central search API (`central.sonatype.com/solrsearch/select`) supports checksum (`1:`) and `a:`/`v:` queries; `JarCoordinateResolver` uses it and is overridable via `MAVEN_SEARCH_URL`. `search.maven.org` was flaky (timeouts, empty results for existing artifacts), so it is not the default (learned 2026-10-07).
- `cli.py` is at pylint's 1000-line module limit (`.pylintrc` must not change); put new helpers/classes in `util/` instead, as done with `LoggingGroup` (learned 2026-10-25).
- `MAVEN_CENTRAL_URL` defaults to the googleapis mirror (`maven-central.storage-download.googleapis.com`); there is no separate mirror env var, so tests mock that host (learned 2026-10-25).
- `run-tests.yml` pins an older Poetry (2.1.1) than local, so after re-locking, confirm that version accepts the lock file with `poetry check --lock` (learned 2026-12-31).
