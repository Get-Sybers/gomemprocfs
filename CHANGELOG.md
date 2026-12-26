# Changelog

All notable changes are documented here, following
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed

- CI calls BalrogsGate v0.8.0 (was v0.5.0).

## [0.3.0] - 2026-12-26

Fuzz tests and a comparison with the library's own header found that several answers of
MemProcFS were read from the wrong place. **Whoever uses the constants for process strings
or module types has to look at "Changed".**

### Added

- **The practices of the [OpenSSF](https://openssf.org/).** Its Scorecard runs every
  week and shows what it finds under *Security, Code scanning*. `SECURITY.md` says by
  when a report is answered, and GitHub's form for a private report is switched on. The
  scan reads a clone, because GitHub's archive of this repository leaves out `.github/`.
- **Fuzz tests for what comes back from the library**: C strings and fields of fixed
  size, the entries behind a list's header, and the conversion of processes, modules,
  VADs, handles, imports and PFNs, each member of which is checked against the place
  that `vmmdll.h` gives it. A test holds the layout of every other structure to the
  header too. All of them run without the library.
- `ModuleTypeNotLinked` and `ModuleTypeInjected`, which the library has as well.

### Changed

- **Breaking: the constants have the library's numbers.**
  `ProcessInformationOptStringPathKernel`, `…PathUserImage` and `…Cmdline` are 1, 2 and
  3, `ModuleTypeNormal` and `ModuleTypeData` are 0 and 1. `ModuleTypeUnknown` is gone,
  as the library has no such type. The header has had these numbers since MemProcFS 5.0.
  Whoever asked for `…PathUserImage` was given the kernel's path, and has to ask for
  `…PathKernel` to go on getting it: a process that has ended may have no other.

### Fixed

- **A registry value with a name of 512 bytes or more ended the program.**
  `GetRegistryValues` panicked on it, and whoever can write to a registry can make one.
  `GetRegistrySubKeys` ended at a key with such a name and left out those behind it.
- The names of registry keys and values had their terminating null at the end, so
  comparing one with a name never matched.
- **`GetProcessInfoString` never gave a command line**, and gave the kernel's path for
  the user's image path and the other way round.
- `GetPfnList` read every entry from four bytes too early, and `GetVMList` never found a
  virtual machine: the headers of both lists were too short here.
- `IatThunk.Hint` was always 0.
- `Module.Type` was one off: a normal module was `ModuleTypeUnknown`.
- `ProcessInfo.Name`, `NameLong` and the names of hives ended with their field and not
  with their null, so what was left over behind it was part of the name.
- `Module.IsWow64` and `IatThunk.Is32Bit` could be neither true nor false when the
  library's number for true was not 1.
- `MemRead`, `MemReadEx`, `VmMemRead` and `ScatterHandle.Read` panicked when asked for 0
  bytes. They give none.

## [0.2.1] - 2026-12-26

### Added

- The conformance gate of the get-sybers standard (DX_DFIR
  `docs/reference/build-and-test.md`): `make conform` (gofmt, vet, build,
  shuffled tests with coverage, `go mod tidy -diff`, Windows and macOS
  cross-compiles, a `go:generate` drift check and `scripts/structlint.sh`),
  `make lint` (golangci-lint v2, `.golangci.yml`) and `make vuln`
  (govulncheck), run by the `CI` workflow on pull requests and `main` — on
  amd64 and arm64 — with `all_green` as the one required status check. It
  replaces the `Build` workflow.
- Repository hygiene: `.editorconfig`, `.gitattributes`, `.shellcheckrc`,
  Dependabot (actions and Go modules, weekly, grouped), `CODEOWNERS`, a
  security policy and a pull-request template.
- **A release is made from this file.** A version section here, once every check has passed on
  `main`, is tagged and released by BalrogsGate's release workflow.

### Changed

- The `Test` workflow (the MemProcFS integration tests against a real memory
  dump) pins its actions by commit, scopes its permissions, and runs only
  where the `GCS_MEMDUMP_PATH` variable and the Google Cloud secrets are
  configured; elsewhere it is skipped instead of failing.
- **CI is a caller of BalrogsGate.** `.github/workflows/ci.yml` calls BalrogsGate's reusable
  workflows at a pinned release: the lint and docs tiers, the Go gate (structure, gofmt, vet, tidy,
  golangci-lint, build and test on two platforms, a build for `windows/amd64` and `darwin/arm64`, the `go generate` check, govulncheck),
  the verdict behind `all_green`. `make conform` stays as the gate on a developer's
  machine. The configuration the lint and docs tiers read is new under `.github/`.
- **A weekly "Update pins" workflow.** `.github/workflows/update.yml` calls BalrogsGate's update
  workflow every Monday: the hook revisions in `.github/.pre-commit-config.yaml` move to the newest
  release at least seven days old and the `go` directive to the newest Go, in one signed pull
  request that the gate then judges.
- **The `go` directive is 1.27.5**, the newest Go release, raised from 1.27.1. govulncheck finds
  nothing this module reaches in either; BalrogsGate's Go gate builds, tests and checks with the Go
  that `go.mod` names, so the directive is kept current.
- CI calls BalrogsGate v0.4.0 (was v0.2.0).

### Fixed

- `NewVmm` returned a nil `*Vmm` with a nil error when the native functions
  could not be bound, and ignored a failure to convert an initialisation
  argument (the gate's `ineffassign` finding). Both now return the error.
- gofmt on nine files; a test variable's dead initial value; comment
  spellings.
- **`scripts/go-conform.sh` could skip the `go generate` drift check.** It tested for a directive
  with a pipe that ended in `grep -q`, which under `pipefail` is a race: a module with a directive
  could be taken for one without. The files are listed first now and the list is tested.
  `scripts/structlint.sh` reads `go.mod`'s JSON from a here-string for the same reason. shellcheck
  0.12 reports both, and the weekly pin raise brings that version.

## [0.2.0] - 2026-10-04

The custody release: the module path moves to `github.com/Get-Sybers/gomemprocfs`
and the `go` directive to 1.27.1. Earlier tags are the upstream history; see
the git log.

## [0.1.3] - 2026-05-04

## [0.1.2] - 2026-03-28

## [0.1.1] - 2026-03-24

[Unreleased]: https://github.com/Get-Sybers/gomemprocfs/compare/v0.2.1...HEAD
[0.2.1]: https://github.com/Get-Sybers/gomemprocfs/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/Get-Sybers/gomemprocfs/compare/v0.1.3...v0.2.0
[0.1.3]: https://github.com/Get-Sybers/gomemprocfs/compare/v0.1.2...v0.1.3
[0.1.2]: https://github.com/Get-Sybers/gomemprocfs/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/Get-Sybers/gomemprocfs/releases/tag/v0.1.1
