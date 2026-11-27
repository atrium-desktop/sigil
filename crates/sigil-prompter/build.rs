//! Relay the rpaths that `optics-app` (`links = "optics_app_rs"`) republishes
//! for the app/ui/window/gfx shared objects, so that a shared-mode
//! `sigil-prompter` binary and its tests run without `LD_LIBRARY_PATH`.
//!
//! The upstream `optics_build::relay_rpaths` helper does the work. When the
//! Optics build linked the static archives, the published list is empty and
//! no rpath is emitted. Windows needs no rpath.
//!
//! The link mode comes from the build, not from this script. Sigil's workspace
//! manifest enables the `static` feature. Linked `dev` worktrees set
//! `OPTICS_DYNAMIC=1` in `.cargo/config.toml` for shared-library iteration
//! (`docs/dev/optics-local-development.md`). Release artifacts are checked with
//! `scripts/check-optics-link.sh --expect static`.

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    optics_build::relay_rpaths(&["DEP_OPTICS_APP_RS_RPATHS"], false);
}
