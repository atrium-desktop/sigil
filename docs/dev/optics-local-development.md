# Local Optics Development

This guide defines how to develop and integrate Sigil against a local sibling
**Optics** checkout. To keep canonical builds isolated from machine-local
overrides, the workflow uses a linked Git worktree while keeping one committed
Cargo graph and one canonical `Cargo.lock` across both worktrees; the linked
development worktree (`dev`) only points the native build scripts at the sibling
Optics checkout and selects shared libraries for fast iteration.

## 1. Architecture and Invariants

| Concern | Primary worktree (`main`) | Development worktree (`dev`) |
|---------|---------------------------|------------------------------|
| Directory | `../sigil/` | `../sigil-dev/` |
| Branch | `main` | `dev` |
| `Cargo.toml` | Identical; `features = ["static"]` on `optics-app` | Identical |
| Rust bindings | Pinned Optics Git tag (`v0.0.87`) | Same pinned Git tag |
| `Cargo.lock` | Canonical, committed | Same canonical lockfile |
| Cargo config | `.cargo/config.toml` absent (uses installed Optics) | Copied from [.cargo/optics-local.toml](../../.cargo/optics-local.toml) |
| Native discovery | System-installed Optics (or explicit `OPTICS_*` env vars) | Sibling `../optics` via `OPTICS_SOURCE_DIR` / `OPTICS_BUILD_DIR` |
| Native linkage | Static `liboptics_*.a` (default `static` feature) | Shared `../optics/build/` via `[env] OPTICS_DYNAMIC = "1"` + rpath relay |
| Target cache | Primary `target/` | Worktree-local `target/` |

### Core Invariants

1. **One canonical Cargo graph.** The committed `Cargo.lock` resolves the
   tagged Optics Git sources in both worktrees. Local development never uses a
   `[patch]`, so `cargo check --locked` and `cargo metadata --locked` mean the
   same thing everywhere and the lockfile is committable from `dev`.
2. **Environment selects the native tree, not the dependency graph.** The
   `-sys` build scripts accept `OPTICS_SOURCE_DIR` and `OPTICS_BUILD_DIR`;
   `.cargo/config.toml` sets them to `../optics` / `../optics/build`. This keeps
   the Rust crate graph canonical while the C libraries come from a live
   checkout.
3. **Identical manifests.** `main` and `dev` never diverge on `Cargo.toml`
   link settings. The manifest enables `features = ["static"]`; only the
   untracked local `[env]` override selects `OPTICS_DYNAMIC = "1"`.
4. **Optics upstream first.** `main` depends only on an immutable, publicly
   tagged Optics release, never on local or uncommitted Optics state.
5. **Always-buildable main.** Every commit on `main` must pass
   `cargo check --locked --workspace`. The Optics tag bump in `Cargo.toml` and
   the regenerated canonical `Cargo.lock` land in the same atomic commit.
6. **Target isolation.** Keep separate `target/` directories per worktree; do
   not share `CARGO_TARGET_DIR` across canonical and local builds.

## 2. Workspace Setup

```text
projects/
├── sigil/       # Primary worktree on main (canonical)
├── sigil-dev/   # Linked worktree on dev (local Optics checkout)
└── optics/      # Sibling Optics checkout with build/
```

1. **Create the linked worktree** from `projects/sigil/`:
   ```bash
   git worktree add -b dev ../sigil-dev main
   ```
2. **Enable local discovery and hooks** inside `projects/sigil-dev/`:
   ```bash
   cd ../sigil-dev
   cp .cargo/optics-local.toml .cargo/config.toml
   git config core.hooksPath .githooks
   ```
   The template sets `OPTICS_SOURCE_DIR`, `OPTICS_BUILD_DIR`, and
   `OPTICS_DYNAMIC = "1"`. It does not patch Cargo and does not change
   `Cargo.lock`.
3. **Build the sibling Optics tree** (once, or after a fresh checkout):
   ```bash
   meson setup ../optics/build ../optics -Dtests=false -Dbuildtype=debugoptimized
   meson compile -C ../optics/build
   ```
   The default `-Ddefault_library=both` builds both `liboptics_*.so` (local
   iteration) and `liboptics_*.a` (static verification).
4. **Verify discovery and link mode**:
   ```bash
   cargo build -p sigil-prompter
   cargo tree -i optics-app                                                   # must show the pinned git source
   scripts/check-optics-link.sh --expect dynamic target/debug/sigil-prompter  # shared objects
   ```

## 3. Daily Development (`sigil-dev`)

```bash
# Recompile native Optics after C or shader edits:
meson compile -C ../optics/build

# Rust work (no Cargo graph changes, no relink after native-only edits):
cargo check --locked --workspace
cargo test --locked --workspace

# Verify the production static closure on demand:
OPTICS_DYNAMIC=0 cargo build --locked --release -p sigil-prompter
scripts/check-optics-link.sh --expect static target/release/sigil-prompter
```

Do not run concurrent Meson/Ninja builds against `../optics/build` from
multiple terminals.

The pre-commit hook validates the canonical lockfile whenever a `Cargo.toml`
or `Cargo.lock` is staged. It refuses `.cargo/config.toml`, which is a
machine-local pointer and is gitignored.

## 4. Feature-Level Promotion to `main`

`dev` holds fine-grained WIP commits built against local Optics; `main` holds
curated, individually buildable atomic commits.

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

# Confirm the graph resolves the remote tag:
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
git reset --hard main
cargo check --locked --workspace   # local env config still points at ../optics
```

## 5. Rebasing Unpromoted `dev` Work

```bash
cd ../sigil && git pull --ff-only
cd ../sigil-dev
git rebase main
cargo check --locked --workspace
```

The lockfile does not need restoring: it is canonical and is a normal tracked
file in both worktrees.

## 6. Git Hook

[.githooks/pre-commit](../../.githooks/pre-commit):

- validates `cargo metadata --locked` whenever a manifest or lockfile is staged;
- refuses a staged `.cargo/config.toml`;
- does not unstage `Cargo.lock` or rewrite the index.
