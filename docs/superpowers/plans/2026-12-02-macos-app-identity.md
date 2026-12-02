# macOS application identity implementation plan

**Goal:** Correct Binary Studio's system name and branded icon in development and packaged apps without losing profiles.

**Architecture:** Keep Electron's internal name and native application menu aligned with the package/product metadata. Prepare a project-local copy of the installed development runtime with its own bundle identifier, branded Info.plist/icon and verified ad-hoc signature; select it through electron-vite's existing ELECTRON_EXEC_PATH support. Never modify the installed Electron runtime. Preserve the historical `binary-studio` profile and explicitly supplied profiles.

**Scope:** The user's detailed macOS identity request; retain all analysis features and renderer security settings.

- [x] Reproduce missing appMenu and profile migration risk with regression checks. Add a small tested application-identity module; set About metadata and native appMenu while preserving existing menus/shortcuts.
- [x] Add package/builder identity, developer-tools category and ICNS metadata. Add a cached, signed isolated macOS development runtime launcher and npm commands; test stale/corrupt cache handling and original runtime immutability.
- [x] Launch real development and packaged apps, inspect native menus, Dock, About, plist and window; verify HMR/devtools, settings and real analysis. Run typecheck, lint, unit/integration/worker/Electron tests and build, then document exact results and distribution limitations.

No dependency installation, Application ID change, production security relaxation, automatic commit or publication.

Acceptance limits: native accessibility/visual checks unavailable; local packaged/DMG runs were unsigned. Details and failed experimental signing attempt are recorded in docs/MACOS_APP_IDENTITY.md and docs/TEST_REPORT.md. Final review identified and resolved concurrent runtime publication via immutable copies and atomic pointer replacement.
