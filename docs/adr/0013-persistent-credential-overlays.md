---
id: ADR-0013
title: "Persistent Credential Overlays"
status: accepted
date: 2026-12-20
scope: sigil, sigil-vault, sigil-dbus-secrets
supersedes: ADR-0012 (account management)
---

# 0013. Persistent credential overlays

## Decision

Keep the application-facing Secret Service collection stable. Its visible items are the effective view. Explicit user activation survives lock, logout and restart. An unlocked vault publishes the view only after validating all enabled overlays. A locked vault never exposes secret values. Management while locked fails rather than reporting an empty inventory.

A target is the collection ID and exact attribute map. An overlay contains one or more targets. Its captured snapshot is immutable, including explicit absence. Every overlay also has its own persistent working state, initially equal to the snapshot. Updates, deletion and recreation at a covered key belong to that state. Uncovered writes belong to Origin. Changing the attributes of a covered item is rejected to prevent accidental reassignment.

The vault serializes mutations through one writer. Runtime collection maps hold the effective view. A disabled entry parks its working state, an enabled entry parks Origin. Swapping all enabled entries on a private copy reconstructs Origin and the working copies for persistence. Loading performs the inverse before publishing. The encrypted vault commits the complete model together. No extra plaintext files, token fingerprints or per-user startup jobs are needed.

## Ownership and review

The CLI handles terminal feedback, selection and command execution. Collection notifications carry only paths. The same-UID session-bus management interface binds the pending review to the caller's unique bus name. Disconnect releases it. A vault generation change invalidates it. Bus clients running as the user are within this trust boundary.

The vault compares encrypted item records, excludes ambiguous and already covered keys, and rechecks selected entries under the writer lock before commit. A successful capture adopts selected application writes as working values and retains the baseline as Origin. Cancellation leaves application writes untouched. Capture does not provide transaction isolation during login.

## Alternatives and consequences

- Inferring activation from secret equality is ambiguous when two accounts have equal values. Activation is an explicit bit.
- Writing every refresh through to Origin mixes account state. Writing back to the snapshot destroys immutability. Independent working state costs additional encrypted storage and prevents both problems.
- Last-writer-wins priorities conceal conflicts. Enable rejects the entire operation when any target overlaps. Repeating enable retains refreshed values.
- Changing the default collection would also affect unrelated clients. Multiple disjoint overlays can share a collection.
- Saved profiles cannot reliably reconstruct Origin. Preserve their collection without auto-activation. Use matching CLI and daemon versions. The separate encrypted backup format uses v2 for overlay archives and retains v1 for ordinary collections.
- This design covers Secret Service keys only. Application caches, new attribute sets, remote revocation and files remain outside its control.

## Commit and recovery boundaries

A vault writer keeps its permit through disk commit and publication even if the client disconnects. A cooperating second process must pass a file identity and change-time comparison under the vault file lock. A conflicting save fails without updating the local view. Lock invalidates pending reviews and unlock attempts immediately. A save already submitted can finish on disk while locked, with publication deferred until unlock.

The envelope and slots retain version 2. Encrypted payloads containing overlays use version 3 with required `origin` and `overlays` fields. Omitting the old required `collections` field makes readers that predate overlays fail closed. Ordinary vaults keep the v2 payload. Archive versions are independent of payload versions.
