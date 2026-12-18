# Local Worktree

Sigil is developed in two Git worktrees of the same repository: a primary
worktree on `main` (`../sigil/`) that is always canonical, and a linked worktree
on `local` (`../sigil-local/`) that builds against unpublished sibling-repository
state. This guide explains why that split exists, what it isolates, and how to
develop, guard commits, and promote across it.

The pattern is general: any sibling repository that Sigil consumes through a
tagged Git source can be iterated on this way. Today the only such sibling is
**Optics**, so the concrete setup below is written for `../optics`.

Contributors who change only Sigil do not need a local worktree; they follow
[Development Guide](development.md).

## Why a Local Worktree

### The problem

A Sigil change often needs a matching Optics change. That collides with how
`main` is built:

1. **`main` pins a published release.** `Cargo.toml` depends on a tagged
   Optics Git source, `main` links the matching system-installed Optics, and CI
   builds with `--locked`. Unpublished Optics changes are invisible to that
   build.
2. **Rust and C must come from the same Optics commit.** `optics-build` probes
   the C libraries with `pkg-config --exact-version` against
   `CARGO_PKG_VERSION`, so local C libraries cannot be paired with tagged Rust
   bindings, or the reverse.
3. **Consuming local Optics needs a `[patch]`, and the patch must never land.**
   Redirecting the Optics crates to `../optics/crates/*` rewrites `Cargo.lock`
   with path entries. If either reaches `main`, `main` stops building anywhere
   except your machine.
4. **Production links statically; iteration wants shared libraries.** `main`
   embeds `liboptics_*.a` archives, so every C or shader edit in Optics means a
   Rust relink. Linking `../optics/build` dynamically through the rpath relay
   lets a `meson compile` take effect immediately.
5. **Both graphs are needed at the same time.** You still have to verify,
   promote, and release from a canonical tree while local work is in flight.

### Why not something simpler

| Alternative | What goes wrong |
|-------------|-----------------|
| Commit the `[patch]` on a feature branch | `Cargo.toml` diverges between branches, and the patch rides along into squash merges and rebases |
| Toggle `.cargo/config.toml` in one checkout | Every toggle rewrites `Cargo.lock` and invalidates `target/`; a polluted lockfile is one `git add -A` away; canonical and patched builds can never run side by side |
| A second full clone | Works, but duplicates the object store, and `local`/`main` stop sharing refs, so promotion and reset have to go through a remote |
| Environment variables only | Cargo cannot express a dependency `[patch]` through the environment |

### How the local worktree resolves it

A linked worktree shares one repository (objects, refs, hooks) but has its own
working directory, so each problem gets an isolated home:

| Problem | Resolution |
|---------|------------|
| Local Optics state must not reach `main` | The `[patch]` lives only in `sigil-local/.cargo/config.toml`, which is untracked; `Cargo.toml` is identical on both branches |
| Rust and C from the same commit | The `[patch]` and `OPTICS_SOURCE_DIR` / `OPTICS_BUILD_DIR` point bindings and native libraries at the same `../optics` checkout |
| Patched `Cargo.lock` must not be committed | Each worktree has its own working copy of `Cargo.lock`; in local mode the pre-commit hook refuses a staged `Cargo.lock` and release-shaped commits, and it always refuses `.cargo/config.toml` |
| Static production vs. fast dynamic iteration | `OPTICS_DYNAMIC = "1"` is set only in the local worktree's Cargo config; `main` keeps the default `static` feature |
| Cache thrash between graphs | Each worktree keeps its own `target/` |
| Canonical tree always available | `../sigil` on `main` is never patched, so promotion and releases run there while `local` keeps working |
| Getting work from `local` to `main` | Shared refs make squash-promotion and reset between `local` and `main` local operations |

## 1. Architecture and Invariants

| Concern | Primary worktree (`main`) | Development worktree (`local`) |
|---------|---------------------------|------------------------------|
| Directory | `../sigil/` | `../sigil-local/` |
| Branch | `main` | `local` |
| `Cargo.toml` | Identical; `features = ["static"]` on `optics-app` | Identical |
| Rust bindings | Pinned Optics Git tag | Patched to `../optics/crates/*` via `.cargo/config.toml` |
| `Cargo.lock` | Canonical, committed | Locally rewritten by Cargo `[patch]`; never committed from `local` |
| Cargo config | `.cargo/config.toml` absent (uses installed Optics) | Copied from [.cargo/optics-local.toml](../../.cargo/optics-local.toml) |
| Native discovery | System-installed Optics (or explicit `OPTICS_*` env vars) | Sibling `../optics` via `OPTICS_SOURCE_DIR` / `OPTICS_BUILD_DIR` |
| Native linkage | Static `liboptics_*.a` (default `static` feature) | Shared `../optics/build/` via `[env] OPTICS_DYNAMIC = "1"` + rpath relay |
| Target cache | Primary `target/` | Worktree-local `target/` |

### Core Invariants

1. **Co-versioned Rust and C in `local`.** Upstream `optics-build` probes C
   libraries with `pkg-config --exact-version` against `CARGO_PKG_VERSION`, and
   pre-1.0 Optics SONAMEs carry the full version. Patching the Optics crates to
   `../optics/crates/*` guarantees that Rust wrappers, `-sys` crates, C headers,
   and `liboptics_*.so` always come from the same local commit — even when
   `../optics` has bumped past the tag pinned in `Cargo.toml`.
2. **Primary `main` owns the canonical `Cargo.lock`.** Under a local `[patch]`,
   Cargo rewrites `Cargo.lock` with path entries. That local lockfile drift is
   an expected, isolated trade-off of the `local` worktree; `.githooks/pre-commit`
   refuses staged `Cargo.lock` edits and release-shaped commits while the patch
   is active, without mutating the Git index.
3. **Identical manifests.** `main` and `local` never diverge on `Cargo.toml`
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
├── sigil-local/      # linked worktree on local (local Optics checkout)
└── optics/         # sibling Optics checkout with build/
```

1. **Create the linked worktree** from `projects/sigil/`:
   ```bash
   git worktree add -b local ../sigil-local main
   ```
2. **Enable local Optics patching, discovery, and hooks** inside `projects/sigil-local/`:
   ```bash
   cd ../sigil-local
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
   Leave the modified `Cargo.lock` unstaged in `sigil-local`.
5. **Verify discovery and link mode**:
   ```bash
   cargo build -p sigil-prompter
   cargo tree -i optics-app                                                   # must show ../optics/crates/optics-app
   scripts/check-optics-link.sh --expect dynamic target/debug/sigil-prompter  # shared objects
   ```

## 3. Daily Development (`sigil-local`)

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
`sigil-local` will normally show `M Cargo.lock`. Leave it unstaged; if you stage
it by mistake, `.githooks/pre-commit` refuses the commit cleanly and tells you
how to unstage it.

## 4. Feature-Level Promotion to `main`

`local` holds fine-grained WIP commits built against local Optics; `main` holds
curated, individually buildable atomic commits with a canonical `Cargo.lock`.

### 4.1 Publish the Optics tag first

Before tagging, check the latest run of the
[Optics canary](../../.github/workflows/optics-canary.yml) workflow (weekly, or
start it by hand with an `optics_ref`). It builds and tests Sigil against
Optics `main` with the same `[patch]` this worktree uses, in both link modes,
so a red run flags upstream breakage before the bump rather than during it.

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
git merge --squash local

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

### 4.3 Reset `local` onto `main`

Because `local`'s changes now live in the squash commit on `main`, reset rather
than rebase:

```bash
cd ../sigil-local
git checkout -- Cargo.lock
git reset --hard main
cargo check --workspace   # local [patch] and [env] still point at ../optics
```

## 5. Rebasing Unpromoted `local` Work

```bash
cd ../sigil && git pull --ff-only
cd ../sigil-local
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
