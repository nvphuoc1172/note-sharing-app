# Repository Guidelines

## Project Structure & Module Organization

This repository contains the C++17/CMake client-server scaffold, authentication, session revocation, access control, SQLite storage foundations, and authentication tests. Note encryption, note CRUD, and sharing currently have interface/schema foundations only. See [docs/STATUS.md](docs/STATUS.md) for evidence and verification limits. Confirmed baseline decisions:

- **Language & interface:** C++17 command-line interface (CLI), primary demo target on Windows.
- **Toolchain & build:** MSYS2 (`UCRT64`) with GCC, CMake, and OpenSSL 3.x (details tracked in [docs/DESIGN.md](docs/DESIGN.md)).

Store supporting project documentation in `docs/`, including plans, design specs, diagrams, daily logs (`docs/logs/YYYY-MM-DD.md`), and development instructions. Create and update reports only in `project_02_report/`; do not update or synchronize report copies in `docs/`. Keep `AGENTS.md` at the repository root as contributor instructions.

Use `docs/Lab01-report-original.docx` as the writing and presentation reference for Lab02. Preserve its formatting and layout while adapting the subject matter to Lab02 requirements. The authoritative editable Lab02 report is `project_02_report/23120037-23120068-23120074-23120154.docx`. Its body currently contains headings only; add implementation claims and results only when supported by evidence.

Use the assignment's submission layout when implementation begins:

- `project_02_source/`: client, server, shared protocol definitions, and build configuration. Separate encryption, authentication, storage, and access-control responsibilities.
- `project_02_test/`: automated tests, fixtures, and instructions for reproducing results.
- `project_02_report/`: editable reports and final PDF exports, maintained directly in this directory.

Notes may be arbitrary files; a note editor is unnecessary. Keep fixtures small and synthetic. Avoid committing generated binaries, local databases, or temporary decrypted files.

## General Collaboration Rules

- **Ask when anything is missing or unclear; never act on assumptions.** Before making unconfirmed technical choices, filling gaps, inventing details, or taking actions outside confirmed scope, ask the user directly. Only proceed independently on work backed by explicitly confirmed requirements or verified repository evidence.

## Daily Team Log Rules

- Maintain one daily log file per calendar day under `docs/logs/YYYY-MM-DD.md` (for example `docs/logs/2026-12-03.md`).
- Daily logs are local-only and must remain ignored by Git. Do not stage, commit, force-add, or add ignore exceptions for files under `docs/logs/`. The automatic staging rule excludes daily logs; removing previously tracked logs from the index must preserve their local copies.
- Structure every daily log with a dedicated section for each of the four team members:
    - Nguyễn Thanh Khánh Hà (`23120037`)
    - Lê Nguyễn Minh Nhật (`23120068`)
    - Nguyễn Văn Phước (`23120074`)
    - Nguyễn Thanh Phong (`23120154`)
- **Other members (Hà, Nhật, Phong):** Update their daily entries strictly from verified git commits in the repository (citing commit hash and factual summary). If a member has no commits for that date, state explicitly that no commits were recorded rather than inventing activity.
- **Nguyễn Văn Phước (`23120074`, repository owner):** Record verified work and key chat outputs/decisions from sessions between Phước and the Agent, in addition to any git commits.

## Report Writing Rules

- Do not insert source code, code snippets, or screenshots of code into the report. Explain implementation through prose, diagrams, and tables.
- Do not invent missing information, implementation details, member contributions, measurements, test results, or references. Base factual claims on the assignment, verified project evidence, or information confirmed by the user.
- If information is missing, ambiguous, inconsistent, or incorrect, ask the user immediately before drafting or changing the affected content. Do not silently guess, fill gaps, or resolve discrepancies yourself. Continue only with independent work supported by confirmed information.
- Preserve the reference report's formatting and layout. Edit reports only in `project_02_report/`.

## Build, Test, and Development Commands

Build and run tests from the repository root using the configured C++17/OpenSSL toolchain:

```sh
cmake -S project_02_source -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build -j4
ctest --test-dir build --output-on-failure -V
```

Targets are `note_server`, `note_cli`, `auth_unit_tests`, and `auth_integration_tests`. Setup, server configuration, CLI usage, and reported tool versions are documented in `docs/README.md`. Verify the actual environment before claiming a successful build or test run.

Current repository checks:

- `git status --short`: inspect changed and untracked files.
- `git diff --check`: check tracked changes for whitespace errors.

## Coding Style & Naming Conventions

Follow the chosen language's standard formatter and record its command in `docs/README.md`. Until configured, use four spaces, avoid tabs, and follow language-appropriate naming conventions consistently. Use descriptive names such as `expires_at` and `note_id`. Document protocol fields and timestamp units explicitly.

## Testing Guidelines

The current suite uses `project_02_test/test_framework.hpp`, a local C++ test runner integrated with CTest, rather than the doctest option in the initial design. It contains 14 authentication unit cases and 6 integration cases. No numerical coverage target has been selected. Use descriptive test names, for example `expired_share_is_rejected`.

Cover registration/login success and failure, authorization, encryption/decryption, ciphertext tampering, key protection, expired and revoked links, and Diffie-Hellman session-key exchange. Include reproducible client-server integration tests. Record actual commands and results; distinguish untested behavior from verified behavior.

## Commit & Pull Request Guidelines

Follow Conventional Commits and the repository-specific guidance in [docs/COMMIT_GUIDE.md](docs/COMMIT_GUIDE.md). Use `type(scope): description`, for example `feat(crypto): encrypt note files before upload`. Keep subjects imperative, within 72 characters, and commits focused on one coherent change. Include relevant tests with the behavior they verify; report edits use `docs(report)`.

Pull requests should explain the change, related assignment requirement, validation performed, and remaining limitations. Link relevant issues when available; include sample output for CLI changes.

## Agent Staging and Commit Permissions

- After completing and checking a task, automatically stage the changes belonging to that task and prepare a Conventional Commit message for the user to review.
- Inspect the diff before staging. Preserve unrelated user changes and existing staging; do not use blanket staging or unstage others' work.
- Do not create local commits, amend commits, or run other operations that create or rewrite commits unless the user explicitly requests the relevant operation.
- Do not push to a remote unless the user explicitly requests it. Permission to stage or prepare a message does not authorize a commit; permission to commit locally does not authorize a push.
- In the handoff, identify the staged files and provide the proposed commit message. Do not treat a prepared message as a completed commit.

## Security & Configuration

Encrypt notes on the client before upload. Use established cryptographic libraries, authenticated encryption, safely hashed passwords, and secure session tokens. Never commit passwords, tokens, private keys, or real note contents. Server-side expiry checks must enforce link validity. Document key distribution and storage decisions before implementing sharing, and record dependency versions in the report.
