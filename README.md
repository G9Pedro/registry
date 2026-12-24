# Marrow Registry

Public, zero-bucket index of mods and modpacks for [Marrow](https://marrowmc.com).

Authors host their own release files on GitHub, Codeberg, or GitLab. This repo holds only small, immutable JSON entries pointing at those files with pinned BLAKE3-256 hashes.

## Submit a mod or pack

1. Pack your mod with `marrow pack` (produces a small `code` `.marrow` archive and, when you have `assets/` or `data/`, a separate hash-named `assets` zip so unchanged art is never re-downloaded).
2. Upload the file(s) to a GitHub, Codeberg, or GitLab release.
3. Open [marrowmc.com/submit](https://marrowmc.com/submit/) to generate a single-file PR (`mods/<id>.json` or `packs/<id>.json`).

### Versioning

While Marrow is early, Marrow itself and every mod and pack use `0.0.x` (`0.0.1`, `0.0.2`, `0.0.3`, ...) and release independently.

### Review rules

- **New mods and packs:** Reviewed and merged manually so nobody squats a name.
- **Updates from a listed `owner`:** Auto-merged once CI passes, as long as `owners`/`official` do not change, no existing version is edited, and no new capabilities or PC access are requested.
- **Source only:** Archives may never contain `.dll`, `.so`, `.dylib`, `.exe`, `.class`, `.jar`, or `.wasm`.
- **Immutable versions:** Never delete or edit a published version. Append a new version, or set `"yanked": true`.
- **Allowed hosts (v1):** `github.com`, `codeberg.org`, `gitlab.com` over HTTPS only.

## Launcher and CLI contract (`/registry/v1/`)

Every deploy of `marrowmc.com` publishes minified, CDN-cached JSON:

| Endpoint | Purpose |
|---|---|
| `GET https://marrowmc.com/registry/v1/index.json` | Compact catalog for search and grids (no full descriptions or version histories) |
| `GET https://marrowmc.com/registry/v1/mods/<id>.json` | Full mod entry and all versions |
| `GET https://marrowmc.com/registry/v1/packs/<id>.json` | Full pack entry, pinned mod lists, and optional `recommended_shader` |
| `GET https://marrowmc.com/registry/v1/shaders/<id>.json` | Native Bloodstream shader entry (inline `look` params; no legacy Iris/OptiFine zips) |
| `GET https://marrowmc.com/registry/v1/runtime.json` | Supported Minecraft, Blood, and Marrow ABI metadata |

### Caching and network IO

- Send `Accept-Encoding: gzip, br` and `If-None-Match: <etag>` on every request. Unchanged files return `304 Not Modified` with an empty body.
- Fetch `index.json` once for browsing. Fetch `mods/<id>.json` or `packs/<id>.json` lazily when a user opens an item.
- Check `<MARROW_HOME>/store/v1/layers/<aa>/<blake3>` (and exact byte size) before downloading any layer.
- Verify exact `size` and `blake3` before moving a downloaded file into the store.

### URL hooks (`marrow://`)

- `marrow://install/mod/<id>` (optional `@<version>`)
- `marrow://install/pack/<id>` (optional `@<version>`)
- `marrow://install/shared?name=<name>&mods=<id1>,<id2>`
- `marrow://install/shader/<id>` (installs into shared `<MARROW_HOME>/shaders/looks/<id>.json` for every pack)
- `marrow://install/shader-look?name=<name>&warmth=...&exposure=...&bloom=...&contrast=...&saturation=...&fog=...&vignette=...&tonemap=aces`

### User consent rule (required)

**Never auto-install or auto-update anything on a user's machine.**

- Opening a `marrow://` link must show a confirmation screen in the launcher first (for example, `2 of 6 already on your PC, downloading 4 new`). Nothing downloads until the user clicks **Install** or **Play**.
- Use `marrow add <id> --plan --json` or `marrow play <pack> --plan --json` to compute that screen with zero downloads, then run without `--plan` only after the user clicks.
- Use `marrow update --json` to check for updates. Only pass `--apply` after the user explicitly clicks **Update**.

## Local validation

```sh
bun scripts/validate.ts
```