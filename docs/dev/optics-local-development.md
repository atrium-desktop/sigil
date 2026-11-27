# Local Optics Development

This guide defines how to develop and integrate Sigil against a local sibling
**Optics** checkout. To keep canonical builds isolated from machine-local
overrides while keeping Rust bindings and native C libraries strictly in sync,
the workflow uses a linked Git worktree (`dev`) with a local Cargo `[patch]`
plus shared-library linking (`OPTICS_DYNAMIC = "1"`), and relies on the primary
`main` worktree (`../sigil/`) and a read-only Git hook to protect the canonical
`Cargo.lock`.

## 1. Architecture and Invariants

| Concern | Primary worktree (`main`) | Development worktree (`dev`) |
|---------|---------------------------|------------------------------|
| Directory | `../sigil/` | `../sigil-dev/` |
| Branch | `main` | `dev` |
| `Cargo.toml` | Identical; `features = ["static"]` on `optics-app` | Identical |
| Rust bindings | Pinned Optics Git tag | Patched to `../optics/crates/*` via `.cargo/config.toml` |
| `Cargo.lock` | Canonical, committed | Locally rewritten by Cargo `[patch]`; never committed from `dev` |
| Cargo config | `.cargo/config.toml` absent (uses installed Optics) | Copied from [.cargo/optics-local.toml](../../.cargo/optics-local.toml) |
| Native discovery | System-installed Optics (or explicit `OPTICS_*` env vars) | Sibling `../optics` via `OPTICS_SOURCE_DIR` / `OPTICS_BUILD_DIR` |
| Native linkage | Static `liboptics_*.a` (default `static` feature) | Shared `../optics/build/` via `[env] OPTICS_DYNAMIC = "1"` + rpath relay |
| Target cache | Primary `target/` | Worktree-local `target/` |

### Core Invariants

1. **Co-versioned Rust and C in `dev`.** Upstream `optics-build` probes C
   libraries with `pkg-config --exact-version` against `CARGO_PKG_VERSION`, and
   pre-1.0 Optics SONAMEs carry the full version. Patching the Optics crates to
   `../optics/crates/*` guarantees that Rust wrappers, `-sys` crates, C headers,
   and `liboptics_*.so` always come from the same local commit — even when
   `../optics` has bumped past the tag pinned in `Cargo.toml`.
2. **Primary `main` owns the canonical `Cargo.lock`.** Under a local `[patch]`,
   Cargo rewrites `Cargo.lock` with path entries. That local lockfile drift is
   an expected, isolated trade-off of the `dev` worktree; `.githooks/pre-commit`
   refuses staged `Cargo.lock` edits and release-shaped commits while the patch
   is active, without mutating the Git index.
3. **Identical manifests.** `main` and `dev` never diverge on `Cargo.toml`
   link settings or path dependencies. The manifest enables
   `features = ["static"]`; only the untracked `.cargo/config.toml` applies the
   local `[patch]` and `[env] OPTICS_DYNAMIC = "1"`.
4. **Optics upstream first.** `main` depends only on an immutable, publicly
   tagged Optics release, never on local or uncommitted Optics state.
5. **Always-buildable `main`.** Every commit on `main` must pass
   `cargo check --locked --workspace`. The Optics tag bump in `Cargo.toml` and
   the regenerated canonical `Cargo.lock` land in the same atomic commit.
6. **Target isolation.** Keep separate `target/` directories per worktree; do
   not share `CARGO_TARGET_DIR` across canonical and local builds.

## 2. Workspace Setup

```text
projects/
├── sigil/          # primary worktree on main (canonical)
├── sigil-dev/      # linked worktree on dev (local Optics checkout)
└── optics/         # sibling Optics checkout with build/
```

1. **Create the linked worktree** from `projects/sigil/`:
   ```bash
   git worktree add -b dev ../sigil-dev main
   ```
2. **Enable local Optics patching, discovery, and hooks** inside `projects/sigil-dev/`:
   ```bash
   cd ../sigil-dev
   cp .cargo/optics-local.toml .cargo/config.toml
   git config core.hooksPath .githooks
   ```
   The template patches all Optics crates used by Sigil to `../optics/crates/*`
   and sets `OPTICS_SOURCE_DIR`, `OPTICS_BUILD_DIR`, and `OPTICS_DYNAMIC = "1"`.
3. **Build the sibling Optics tree** (once, or after a fresh checkout):
   ```bash
   meson setup ../optics/build ../optics -Dtests=false -Dbuildtype=debugoptimized
   meson compile -C ../optics/build
   ```
   The default `-Ddefault_library=both` builds both `liboptics_*.so` (local
   iteration) and `liboptics_*.a` (static verification).
4. **Refresh the local lockfile when `../optics` is on a newer version** than
   the tag pinned in `Cargo.toml`:
   ```bash
   cargo update -p optics-app
   ```
   Leave the modified `Cargo.lock` unstaged in `sigil-dev`.
5. **Verify discovery and link mode**:
   ```bash
   cargo build -p sigil-prompter
   cargo tree -i optics-app                                                   # must show ../optics/crates/optics-app
   scripts/check-optics-link.sh --expect dynamic target/debug/sigil-prompter  # shared objects
   ```

## 3. Daily Development (`sigil-dev`)

```bash
# Recompile native Optics after C or shader edits:
meson compile -C ../optics/build

# Rust work (no Rust relink needed after C/shader-only edits):
cargo check --workspace
cargo test --workspace

# After `../optics` bumps its workspace version ahead of `Cargo.toml`:
cargo update -p optics-app

# Verify the production static closure on demand:
OPTICS_DYNAMIC=0 cargo build -p sigil-prompter
scripts/check-optics-link.sh --expect static target/debug/sigil-prompter
```

Do not run concurrent Meson/Ninja builds against `../optics/build` from
multiple terminals.

Because Cargo rewrites `Cargo.lock` under `[patch]`, `git status` in
`sigil-dev` will normally show `M Cargo.lock`. Leave it unstaged; if you stage
it by mistake, `.githooks/pre-commit` refuses the commit cleanly and tells you
how to unstage it.

## 4. Feature-Level Promotion to `main`

`dev` holds fine-grained WIP commits built against local Optics; `main` holds
curated, individually buildable atomic commits with a canonical `Cargo.lock`.

### 4.1 Publish the Optics tag first

In `projects/optics/`:

```bash
cd ../optics
git checkout main && git pull --ff-only
git tag -a vX.Y.Z -m "vX.Y.Z"
git push origin vX.Y.Z
meson compile -C build
```

### 4.2 Squash, re-pin, verify, commit on `main`

In `projects/sigil/` (primary worktree, no local `.cargo/config.toml`):

```bash
cd ../sigil
git pull --ff-only
git merge --squash dev

# Update the Optics tag in Cargo.toml (and .github/workflows/*.yml OPTICS_TAG)
# to vX.Y.Z, then regenerate the canonical lockfile against the published tag:
cargo check --workspace
cargo check --locked --workspace

# Confirm the graph resolves the remote tag (no local path entries):
cargo tree -i optics-app

# Full locked verification. Omit OPTICS_* when matching Optics is installed
# system-wide; otherwise point at the sibling build with absolute paths
# (Cargo runs git-dependency build scripts from its checkout dir, not $PWD):
OPTICS_SOURCE_DIR="$(realpath ../optics)" \
OPTICS_BUILD_DIR="$(realpath ../optics/build)" \
  cargo test --locked --workspace
OPTICS_SOURCE_DIR="$(realpath ../optics)" \
OPTICS_BUILD_DIR="$(realpath ../optics/build)" \
  cargo build --locked --release --workspace
scripts/check-optics-link.sh --expect static target/release/sigil-prompter

git commit -m "feat(<scope>): <summary>

Adopt Optics vX.Y.Z."
git push origin main
```

### 4.3 Reset `dev` onto `main`

Because `dev`'s changes now live in the squash commit on `main`, reset rather
than rebase:

```bash
cd ../sigil-dev
git checkout -- Cargo.lock
git reset --hard main
cargo check --workspace   # local [patch] and [env] still point at ../optics
```

## 5. Rebasing Unpromoted `dev` Work

```bash
cd ../sigil && git pull --ff-only
cd ../sigil-dev
git checkout -- Cargo.lock
git rebase main
cargo check --workspace
```

Restore `Cargo.lock` before rebasing so Git never sees a conflict with the
locally patched lockfile; Cargo regenerates it on the next build.

## 6. Git Hook

[.githooks/pre-commit](../../.githooks/pre-commit) is strictly read-only — it
never unstages files or mutates the Git index:

- always refuses a staged `.cargo/config.toml`;
- in local patch mode (`.cargo/config.toml` contains
  `[patch."https://github.com/ming2k/optics"]`), refuses staged `Cargo.lock`
  changes and release-shaped version bumps in `Cargo.toml`;
- in canonical mode (primary `main` worktree, no Optics `[patch]`), validates
  `cargo metadata --locked` whenever any `Cargo.toml` or `Cargo.lock` is staged.
