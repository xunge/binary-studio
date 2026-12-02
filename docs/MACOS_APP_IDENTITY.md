# macOS application identity

The macOS system name is read from the application Bundle, independently of Electron's internal name. `app.setName()` alone does not change it ([Electron app API](https://www.electronjs.org/docs/latest/api/app#appsetnamename)). Electron's [packaging documentation](https://www.electronjs.org/docs/latest/tutorial/application-distribution) describes the Bundle metadata involved.

## Development

```sh
npm run dev                    # platform-aware; branded runtime on macOS
npm run dev:mac                # macOS explicitly
npm run dev:mac:prepare        # prepare/verify and print the runtime paths
npm start                      # built-output preview with the same branded runtime
npm run test:identity          # real Electron identity/settings/security check
ELECTRON_ENTRY=scripts/check-app-identity.mts npm run dev:mac
```

Node.js 24+ and macOS's PlistBuddy/codesign tools are used; no additional package or global runtime is installed. `node_modules/electron/dist/Electron.app` is only read. An independent copy is stored under ignored `node_modules/.cache/binary-studio-macos/<fingerprint>/runtime-*/Binary Studio.app`, with identifier `com.binarystudio.app.dev`. Its plist and ICNS are branded, its original development entitlements/flags are retained, and its ad-hoc signature is sealed and strictly verified before use. A relative `current` symlink is published atomically; existing copies are immutable even during concurrent preparation or corrupt-cache repair. Old fingerprint directories may be removed when no corresponding development app is running.

The executable inside the development Bundle stays named `Electron` so `app.isPackaged` remains false. Its Bundle/system name is Binary Studio. electron-vite uses the selected executable through its existing `ELECTRON_EXEC_PATH` support; renderer HMR, Main/preload rebuilds and View → Toggle Developer Tools remain available. Preparation failure stops startup with an error instead of silently launching the default Electron Bundle. `dev:mac` fails explicitly on other platforms; ordinary `dev`/`start` retain electron-vite on those platforms.

## Production and settings

`package.json` uses `name: binary-studio`, `productName: Binary Studio`. `electron-builder.yml` keeps **com.binarystudio.app**, sets both CFBundle names to Binary Studio, `CFBundleIconFile: icon.icns`, developer-tools category and the real `build/icon.icns`. The application is **Binary Studio.app**; the ARM64 DMG is **Binary Studio-0.3.3-arm64.dmg**. Windows ICO/Linux PNG assets use the same supplied logo.

Before ready, `configureApplicationIdentity()` calls `app.setName('Binary Studio')` and retains the historical `<appData>/binary-studio` profile and session storage directory. Explicit custom userData/sessionData paths are retained. The analysis engine configuration remains `analysis-engines.json` in that directory. Existing per-origin browser storage is not moved between the HTTP development origin and packaged file origins; this change adds no cross-origin storage migration.

The native appMenu supplies About Binary Studio, Hide Binary Studio and Quit Binary Studio. File/Edit/View/Navigate/Analysis/Tools/Help and existing shortcuts remain. The About panel receives the product name, application version and icon explicitly. Window/HTML titles and Dock PNG use the same brand. Renderer `contextIsolation=true`, `nodeIntegration=false`, `sandbox=true` and production signing/entitlement policy are unchanged.

Standard packaging:

```sh
npm run build:mac
```

Local acceptance reused the installed Electron distribution, without downloading/upgrading Electron or using signing credentials:

```sh
npm run build
CSC_IDENTITY_AUTO_DISCOVERY=false node_modules/.bin/electron-builder --mac --dir --config.electronDist=node_modules/electron/dist
CSC_IDENTITY_AUTO_DISCOVERY=false node_modules/.bin/electron-builder --mac dmg --arm64 --prepackaged 'dist/mac-arm64/Binary Studio.app'
hdiutil attach -readonly -nobrowse 'dist/Binary Studio-0.3.3-arm64.dmg'
```

These local production artifacts are **unsigned and not notarized**, not distribution-certified releases. An experimental `mac.identity=-` build with Hardened Runtime failed at dyld library validation (no common Developer ID Team ID); it was replaced with the original unsigned-policy artifact. Production entitlements were not relaxed to bypass that failure. A Developer ID signed/notarized release has not been validated.

## Actual acceptance — 2026-12-02

| Check                                    | Development                                                                                 | Local packaged app / mounted final DMG                                                       |
| ---------------------------------------- | ------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------- |
| Actual native process launched           | Yes, isolated Bundle                                                                        | Yes, actual app.asar / mounted Bundle                                                        |
| macOS NSRunningApplication localizedName | Binary Studio                                                                               | Binary Studio                                                                                |
| Bundle names, ID, category, ICNS         | Correct; dev-specific ID                                                                    | Correct; production ID unchanged                                                             |
| Window/HTML title                        | Binary Studio                                                                               | Binary Studio                                                                                |
| About/Hide/Quit menu labels              | Real Electron menu assertions passed                                                        | Same built Main code; no native visual assertion                                             |
| Dock icon                                | Real setIcon call with exact branded bitmap verified                                        | Correct Bundle ICNS hash and real app icon present; visual appearance not asserted           |
| HMR/devtools                             | Real source edit reached Renderer without page reload; devtools opened                      | Not a production feature                                                                     |
| Existing settings                        | Custom-profile engine settings read unchanged through real IPC; historical-path unit checks | Real getEngineSettings IPC succeeded                                                         |
| ARM64 sample analysis                    | 5 real functions, assembly and printf pseudocode rendered                                   | 5 functions, 16 selected-function instructions, printf pseudocode; repeated from mounted DMG |
| File close / process cleanup             | Existing complete Electron PID assertions passed                                            | Observed Rizin PID exited after window close                                                 |

Native accessibility inspection was blocked (`osascript` not allowed assistive access, -1719); the desktop inspection tool also timed out. Therefore native menu rendering, Hide/Quit interaction, the About panel's visual contents, Dock appearance and Finder UI appearance require a manual visual pass. They are **not** reported as visually verified. Menu roles/labels, OS process name, Bundle metadata, resource hashes and renderer behavior were tested programmatically. The identity helper invokes the actual About panel API and verifies developer tools; it does not claim to read native panel text.

Modified areas: `src/main/app-identity.ts`, `src/main/index.ts`, renderer HTML title, package/builder/Node typecheck configuration, development and identity scripts, identity unit/runtime integration tests, PNG/ICNS/ICO brand assets and development/test documentation. No engine implementation or saved analysis model was changed.
