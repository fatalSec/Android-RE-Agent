# RASP Detection Playbook (Anti-Debug / Root / Emulation / Hook / Tamper / Attestation / Pinning / Screen-capture / Accessibility / Cloning)

Loaded on demand from `java-analysis`. Rules, workspace paths, and optional-KB handling: `AGENTS.md` / `SKILL.md`.

**Contents:** [§1 Anti-debug](#1-anti-debug) · [§2 Anti-root](#2-anti-root) · [§3 Anti-emulation](#3-anti-emulation) · [§4 Anti-hook](#4-anti-hook-frida--xposed) · [§5 Integrity/signature](#5-anti-tamper--integrity--signature-verification) · [§6 Attestation](#6-device--app-attestation-play-integrity-safetynet) · [§7 SSL pinning/VPN](#7-ssl-pinning--network-mitm--proxyvpn-detection) · [§8 Screen-capture/overlay](#8-screen-capture--overlay--tapjacking) · [§9 Accessibility/IME](#9-accessibility-service--input-method-abuse-detection) · [§10 Cloning](#10-app-cloning--multi-user--work-profile-detection) · [§11 Niche](#11-other--niche-name-if-seen) · [Triggers](#triggers--when-checks-run-determine-before-patching) · [Reactions](#reaction-patterns-dont-stop-at-the-first-gate) · [Reporting](#reporting-all-rasp)

**Scope:** Java/Smali-layer RASP. Native (`.so`) RASP — inline `ptrace`/SVC anti-debug, native `/proc/*/maps` scanning, JNI/native-method integrity — lives in the `native-analysis` skill; pivot there whenever a check is offloaded to a loaded library.

**Authorized testing only** (`authorization_unclear` is a locked decision — confirm per the Decision policy if in doubt). This skill *locates and explains* checks; actually **neutralizing** one (patch/NOP) is **`→ Decision point: modify_target`** (locked). Reporting stays factual (which method to stub/return, which smali branch to patch), not a distribution-ready cracking recipe.

**Method — KB first, then sweep, then pivot**
0. **KB first (when the KB is registered).** Before you code-search *anything*, invoke the `knowledge-base` skill for the category and any suspected product — `kb_search("RootBeer")`, `kb_search("magisk detection")`, `kb_search("frida detection")`, `kb_search("TracerPid")`, `kb_search("<vendor>", topic="protectors")` — and let what it returns (the exact packages, paths, class names, known signatures) **define the literals you search for**. Do **not** sweep `frida`/`magisk`/`ptrace`/`TracerPid` from memory first — that is precisely the miss the KB exists to prevent. (KB not registered → skip to step 1 and use the literals below.)
1. **Plain-text pass** — code-search the KB-derived terms *plus* the literals below. Hits give you the class/method directly.
2. **Zero-hits pivot** — if a protected app returns little or nothing, the checks are almost certainly hidden by string encryption / reflection / native code. **`→ Pivot:`** switch to `references/anti-analysis.md` (§2 strings, §3 reflection) and, if `System.loadLibrary`/`native` methods exist, to `native-analysis` (`native-analysis/SKILL.md` + `native-analysis/references/jni-mapping.md`) — do **not** conclude "no protection".

Many RASP products centralize these in one SDK; identifying it in step 0 (`kb_search("<vendor>", topic="protectors")` — e.g. DexGuard/Guardsquare, Promon SHIELD, AppSealing, Build38, zimperium, freeRASP, RootBeer) and reading its profile short-cuts most of the hand-searching below.

**The per-section lists below are a coverage checklist + illustrative examples — not an exhaustive or authoritative search set.** The specific indicator *values* (su paths, package names, props, ports, class names) are owned by the **KB** (current, obscure, product-specific) or, KB-less, by **your own reasoning about what each check must touch** — not by this file. So: search the KB-derived terms first; treat the literals here as examples to widen from, never a ceiling; never conclude a technique is absent because an example literal didn't hit (missing-content heuristic); and never report a literal as present without confirming it in the code.

---

## 1. Anti-debug
**Vectors & example indicators** (examples, not the full set — KB/reasoning owns it)
- `Debug.isDebuggerConnected`, `Debug.waitingForDebugger`, `android.os.Debug`.
- `ApplicationInfo.FLAG_DEBUGGABLE`, `ro.debuggable`, reading own `debuggable` flag.
- `/proc/self/status` + `TracerPid`, `/proc/<pid>/status`, `ptrace` (usually native → `native-analysis`).
- Timing checks: `System.nanoTime`/`currentTimeMillis` deltas bracketing a block.

**jadx queries:** `search_classes_by_keyword(search_in="code")` for `isDebuggerConnected`, `TracerPid`, `FLAG_DEBUGGABLE`, `waitingForDebugger`; `get_android_manifest(section="application")` to read the `debuggable` attribute.

**Analysis/report:** class+method of each check and the action on detection (exit/crash/silent flag). For testing, note the method whose boolean result to invert or the smali `if-*` to patch. Native `ptrace(PTRACE_TRACEME)` → hand to `native-analysis` (SVC/`ptrace` section).

**KB (use in step 0, before the sweep):** `kb_search("TracerPid")`, `kb_search("anti-debug android")`.

---

## 2. Anti-root
**Vectors & example indicators** (examples, not the full set — KB/reasoning owns it)
- su binaries: `/system/bin/su`, `/system/xbin/su`, `/sbin/su`, `/su/bin/su`, `which su`, `busybox`.
- Build tags / props: `ro.build.tags`, `test-keys`, `ro.secure`, `ro.debuggable`.
- Root-manager packages & Magisk artifacts (e.g. Magisk `com.topjohnwu.magisk`, SuperSU; `magiskhide`, `/sbin/.magisk`, magisk socket names) — the KB carries the current package/artifact set; a package scan should compare against it, not a fixed list here.
- Writable-system / `mount` checks (`/proc/mounts` for `/system` rw), SELinux state (`getenforce`, `/sys/fs/selinux/enforce`, `ro.boot.selinux`), ADB / developer options (`Settings.Global`/`Settings.Secure` `ADB_ENABLED`, `development_settings_enabled`).
- `PackageManager.getInstalledPackages` scanning for root apps, the **RootBeer** library (`com.scottyab.rootbeer`), `Runtime.exec("su"/"which"/"getprop"/"mount")`.

> Build props (`ro.build.tags`, `ro.secure`, …) are frequently read via `SystemProperties.get` **through reflection**, so the literal won't appear — if root/emulation prop checks seem absent, see `references/anti-analysis.md` §3 (reflection) and trace the reflected getter.

**jadx queries:** code-search the above; `get_strings(filter="su")` for resource-side lists; `search_classes_by_keyword(search_term="rootbeer")`; `get_xrefs_to_method` on a central `isRooted()`/`isDeviceRooted()` to find every gate.

**Analysis/report:** enumerate the techniques used, the aggregator method, and the on-detection action. For testing, identify the single boolean sink to neutralize.

**KB (use in step 0, before the sweep):** `kb_search("RootBeer")`, `kb_search("magisk detection")`, `kb_search("su path")`.

---

## 3. Anti-emulation
**Vectors & example indicators** (examples, not the full set — KB/reasoning owns it)
- `Build.FINGERPRINT` / `MODEL` / `MANUFACTURER` / `PRODUCT` / `BRAND` / `DEVICE` / `HARDWARE` compared against `generic`, `goldfish`, `ranchu`, `sdk`, `emulator`, `vbox`, `genymotion`, `Android SDK built for x86`.
- QEMU artifacts: `ro.kernel.qemu`, `ro.hardware` = `goldfish`/`ranchu`, `/dev/socket/qemud`, `/dev/qemu_pipe`, `/sys/qemu_trace`, `qemu.sf.lcd_density`.
- Emulator telephony/identity: fixed/placeholder IMEI, phone number, `android_id`, operator (e.g. the stock AOSP-emulator phone number) — KB has the exact value set.
- Missing sensors / `SensorManager` enumeration, `/proc/cpuinfo` without real SoC, battery/temperature always fixed.

**jadx queries:** code-search `Build.FINGERPRINT`, `goldfish`, `ranchu`, `ro.kernel.qemu`, `15555215554`, `genymotion`; `get_strings` for the same literals in resources.

**Analysis/report:** which signals are checked and the combining logic (any-one vs scored). For testing, note which properties/returns to spoof.

**KB (use in step 0, before the sweep):** `kb_search("emulator detection")`, `kb_search("goldfish ranchu")`, `kb_search("qemu props")`.

---

## 4. Anti-hook (Frida / Xposed)
**Frida vectors & example indicators** (examples, not the full set)
- Ports / strings: `27042`, `27043`, `frida`, `frida-server`, `frida-agent`, `re.frida.server`, `LIBFRIDA`.
- Memory scan: reading `/proc/self/maps` (or `/proc/<pid>/maps`) for `frida`/`gadget`/`linjector`.
- Thread/pipe names: `gum-js-loop`, `gmain`, `gdbus`, `pool-frida`.
- Named pipes / D-Bus probes to the Frida server port.

**Xposed / hooking**
- Xposed & forks: `de.robv.android.xposed.XposedBridge`, `XposedHelpers`, `IXposedHookLoadPackage`, `de.robv.android.xposed.installer`; **LSPosed** (`org.lsposed`), **EdXposed**, and the **Riru / Zygisk** module stack they ride on.
- Stack-trace inspection: `Throwable().getStackTrace()` scanned for `xposed`/`substrate`/hook frames.
- Classloader / native-method integrity: checking whether a `native` method's implementation pointer was moved, loaded-library list scans, `Runtime.exec("cat /proc/self/maps")`.

**jadx queries:** code-search `frida`, `27042`, `/proc/self/maps`, `gum-js-loop`, `de.robv.android.xposed`, `XposedBridge`, `getStackTrace`; pivot native Frida/map-scanning checks to `native-analysis`.

**Analysis/report:** list the frameworks targeted and each detection vector (port, maps scan, thread names, stack trace, native). For testing, note the sink method and whether detection is in Java or the `.so`.

**KB (use in step 0, before the sweep):** `kb_search("frida detection")`, `kb_search("xposed detection")`, `kb_search("/proc/self/maps")`, protector profile for productized anti-hook.

---

## 5. Anti-tamper / integrity & signature verification
**Why it matters here:** this is the category that **breaks after `apk-repack` resigns an APK** — resigning swaps the signing certificate, so any signature check will fire. Find these *before* repacking so you can predict (and, for authorized testing, neutralize) what will trip.

**Vectors & example indicators** (examples, not the full set — KB/reasoning owns it)
- Signature check: `PackageManager.getPackageInfo(..., GET_SIGNING_CERTIFICATES)` (or legacy `GET_SIGNATURES`), `PackageInfo.signingInfo` / `.signatures`, `Signature.toByteArray`, then a `MessageDigest` (SHA-256/MD5) compared to a **hardcoded cert hash**.
- Installer / anti-sideload: `getInstallerPackageName()` / `getInstallSourceInfo()` compared to `com.android.vending` (Play) or an allowlist.
- Package identity: `getPackageName()` vs a hardcoded package; `applicationInfo.sourceDir` / `publicSourceDir`.
- APK/DEX integrity: CRC/hash of `classes.dex` or the whole APK via `ZipFile`/`ZipEntry.getCrc()`, reading own APK through `sourceDir`, embedded checksum constants.

**jadx queries:** code-search `GET_SIGNING_CERTIFICATES`, `GET_SIGNATURES`, `signingInfo`, `getInstallerPackageName`, `getInstallSourceInfo`, `publicSourceDir`, `getCrc`; `get_xrefs_to_method` on the central `verifySignature()`/`checkIntegrity()` aggregator.

**Analysis/report:** the hardcoded expected hash/package/installer, where it's compared, and the on-detection action. **Flag explicitly which of these your resign will trip** and (for testing) the boolean sink or the hardcoded hash to patch. Note native integrity checks (a `.so` CRC-ing the DEX) → `native-analysis`.

**KB (use in step 0, before the sweep):** `kb_search("signature verification bypass")`, `kb_search("APK integrity check")`, `kb_search("installer package check")`.

---

## 6. Device / app attestation (Play Integrity, SafetyNet)
**What:** server-backed integrity — the app asks Google (or a vendor) to attest device/app state and a **server** checks the verdict, so there's often no local boolean to flip; the real gate is remote.

**Vectors & example indicators** (examples, not the full set — KB/reasoning owns it)
- Play Integrity API: `com.google.android.play.core.integrity`, `IntegrityManager`, `StandardIntegrityManager`, `IntegrityTokenRequest`, `requestIntegrityToken`, `integrityToken`.
- SafetyNet (legacy): `com.google.android.gms.safetynet`, `SafetyNetClient`, `attest(`, `ctsProfileMatch`, `basicIntegrity`, `nonce`.
- Vendor attestation SDKs (zimperium, Build38, Approov) — identify via `kb_search`.

**jadx queries:** code-search `IntegrityManager`, `requestIntegrityToken`, `SafetyNet`, `ctsProfileMatch`, `basicIntegrity`, `nonce`.

**Analysis/report:** whether the verdict is checked **locally** (patchable) or **server-side** (not — the token/nonce round-trips to a backend). Say which; for server-side attestation, note that static patching won't help and the finding is "remote integrity gate present." Trace the nonce source and where the token is sent.

**KB (use in step 0, before the sweep):** `kb_search("Play Integrity")`, `kb_search("SafetyNet attestation")`, `kb_search("ctsProfileMatch")`.

---

## 7. SSL pinning / network MITM & proxy/VPN detection
**What:** transport-integrity hardening — the app refuses to talk through a MITM proxy (your interception setup) and may detect proxies/VPNs outright. Highly relevant for authorized testing: this is what blocks traffic capture.

**Vectors & example indicators** (examples, not the full set — KB/reasoning owns it)
- **Pinning:** OkHttp `CertificatePinner` / `.add(` / `sha256/…`; `javax.net.ssl.X509TrustManager` + `checkServerTrusted`; `TrustManagerFactory`; `HttpsURLConnection.setSSLSocketFactory`; `okhttp3.CertificatePinner`; `network_security_config.xml` `<pin-set>`/`<pin>` (read via `get_android_manifest`/`get_resource_file`); Conscrypt; Volley/Retrofit custom `SSLContext`; Flutter (`ssl_pinning`), Cordova/Capacitor pinning plugins.
- **User-CA distrust:** `<trust-anchors>` excluding `user` in NSC, or code rejecting user-store certs.
- **Proxy / VPN:** `System.getProperty("http.proxyHost"/"http.proxyPort")`, `ProxyInfo`, `ConnectivityManager`/`NetworkCapabilities.TRANSPORT_VPN`, `NetworkInterface.getNetworkInterfaces()` scanning for `tun0`/`ppp0`/`tap`.

**jadx queries:** code-search `CertificatePinner`, `checkServerTrusted`, `X509TrustManager`, `setSSLSocketFactory`, `TRANSPORT_VPN`, `http.proxyHost`, `tun0`; read `res/xml/network_security_config.xml` (`get_resource_file`) for `<pin-set>`/`<trust-anchors>`.

**Analysis/report:** the pinned hosts + pin hashes, the trust-manager/pinner class, and proxy/VPN gates. For authorized testing, note the pinning point to neutralize (and that NSC pins vs code pins are bypassed differently). Native/Flutter pinning (BoringSSL in a `.so`) → `native-analysis`.

**KB (use in step 0, before the sweep):** `kb_search("ssl pinning bypass")`, `kb_search("certificate pinning android")`, `kb_search("vpn detection android")`.

---

## 8. Screen-capture / overlay / tapjacking
**What:** UI-integrity defenses — block screenshots and screen recording of sensitive screens, and refuse touches delivered through an overlay (tapjacking / accessibility-driven fraud).

**Vectors & example indicators** (examples, not the full set — KB/reasoning owns it)
- **Screenshot/record block:** `WindowManager.LayoutParams.FLAG_SECURE`, `getWindow().setFlags(FLAG_SECURE…)`, `setRecentsScreenshotEnabled(false)`; `MediaProjection`/`MediaProjectionManager` detection of active capture.
- **Overlay / tapjacking:** `setFilterTouchesWhenObscured(true)`, `onFilterTouchEventForSecurity`, `MotionEvent.FLAG_WINDOW_IS_OBSCURED`/`FLAG_WINDOW_IS_PARTIALLY_OBSCURED`; detecting apps holding `SYSTEM_ALERT_WINDOW` (`Settings.canDrawOverlays`, scanning for overlay windows).

**jadx queries:** code-search `FLAG_SECURE`, `setRecentsScreenshotEnabled`, `MediaProjection`, `setFilterTouchesWhenObscured`, `FLAG_WINDOW_IS_OBSCURED`, `canDrawOverlays`; `get_android_manifest` for `SYSTEM_ALERT_WINDOW` usage.

**Analysis/report:** which screens set `FLAG_SECURE`, whether capture/overlay is actively detected, and the reaction. Note that absence of `FLAG_SECURE` on sensitive screens is itself a finding (quick-wins).

**KB (use in step 0, before the sweep):** `kb_search("FLAG_SECURE")`, `kb_search("tapjacking android")`, `kb_search("screen capture detection")`.

---

## 9. Accessibility-service & input-method abuse detection
**What:** banking/RASP apps detect hostile **accessibility services** (used for overlay-fraud and automation) and untrusted **IMEs/keyloggers**, and may refuse to run.

**Vectors & example indicators** (examples, not the full set — KB/reasoning owns it)
- Accessibility: `AccessibilityManager.getEnabledAccessibilityServiceList`, `Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES`, `Settings.Secure.ACCESSIBILITY_ENABLED`, allow/deny lists of service IDs.
- Input method: `Settings.Secure.DEFAULT_INPUT_METHOD`, `InputMethodManager.getEnabledInputMethodList` checked against a safe-keyboard allowlist.
- Automation cues: `UiAutomation`, `AccessibilityNodeInfo` abuse, injected-event detection (`MotionEvent`/`KeyEvent` source flags).

**jadx queries:** code-search `ENABLED_ACCESSIBILITY_SERVICES`, `getEnabledAccessibilityServiceList`, `DEFAULT_INPUT_METHOD`, `getEnabledInputMethodList`, `UiAutomation`.

**Analysis/report:** which services/IMEs are checked (allowlist vs denylist), and the reaction. **KB (use in step 0, before the sweep):** `kb_search("accessibility service detection")`, `kb_search("keylogger ime detection android")`.

---

## 10. App cloning / multi-user / work-profile detection
**What:** detect the app running as a **clone** (dual-app spaces, parallel-space, VirtualApp/`Parallel Space`/`Island`), under a secondary user, or in a work profile — a common fraud vector.

**Vectors & example indicators** (examples, not the full set — KB/reasoning owns it)
- Data-dir / path identity: `getApplicationInfo().dataDir` / `getFilesDir()` not matching `/data/user/0/<pkg>` or `/data/data/<pkg>`; a `userId`/`uid` outside the primary user (`Process.myUserHandle`, `UserManager`).
- Virtual-space artifacts: known container packages/paths (e.g. VirtualApp `com.lody.virtual`, Parallel Space) — KB carries the current container set — plus duplicated `/proc/self/maps` entries for two app copies, and mismatched `packageName` vs `sourceDir`.
- Work profile: `DevicePolicyManager`, `UserManager.isManagedProfile`-style checks.

**jadx queries:** code-search `dataDir`, `/data/user/`, `myUserHandle`, `UserManager`, `com.lody.virtual`, `com.lbe.parallel`, `isManagedProfile`; `get_xrefs_to_method` on the identity aggregator.

**Analysis/report:** the identity signal checked and the reaction. **KB (use in step 0, before the sweep):** `kb_search("app cloning detection")`, `kb_search("virtualapp detection")`, `kb_search("dual app detection")`.

---

## 11. Other / niche (name if seen)
- **Secure-lock requirement:** `KeyguardManager.isDeviceSecure`/`isKeyguardSecure` — app refuses without a screen lock.
- **Developer options / ADB:** `Settings.Global.ADB_ENABLED`, `development_settings_enabled` (also under anti-root).
- **Screen mirroring / external display:** `DisplayManager` enumerating non-built-in displays.
- **Clipboard / screenshot-of-OTP** hygiene, **time/clock tampering** (`SystemClock.elapsedRealtime` vs wall clock), **mock location** (`Location.isFromMockProvider`).

---

## Triggers — when checks run (determine before patching)
Java-layer checks fire at different lifecycle points; a single patch at one may miss others:
- **`Application.attachBaseContext` / `Application.onCreate`** — earliest app code, before the first Activity (common for the central gate).
- **Static initializers (`static { }`)** and SDK auto-init (`androidx.startup`, a `ContentProvider` running at install-boot).
- **First/each Activity `onCreate`/`onResume`**, or lazily on a sensitive action (login, payment, key use).
- **Watchdog**: `Thread`/`Handler`/`ScheduledExecutorService` re-running checks (see below).

## Reaction patterns (don't stop at the first gate)
Detection and reaction are often decoupled — patching the obvious boolean may not be enough. Look for:
- **Deferred / probabilistic** responses: the check flags a field now and the app degrades, corrupts data, or crashes **later / elsewhere** (not an immediate `System.exit`).
- **Watchdog threads / periodic re-checks**: background `Thread`/`Handler`/`ScheduledExecutor` re-running checks, so a one-time patch gets overwritten or re-triggered.
- **Out-of-band reporting**: the result is sent to a backend (telemetry/attestation) and enforcement happens server-side — nothing local to flip.
- **Multiple redundant sinks**: the same verdict read in several places. Use `get_xrefs_to_method`/`get_xrefs_to_field` on the verdict getter/field to enumerate *every* consumer before concluding you've neutralized it.

---

## Reporting (all RASP)
Summarize as: **technique → class/method (or `.so`) → detection vector → trigger (attachBaseContext / onCreate / static-init / lazy / watchdog) → on-detection action (immediate vs deferred/server-side, per Reaction patterns) → confidence**. Cover all categories present (anti-debug/root/emulation/hook, integrity/signature + attestation, **and** SSL pinning, screen-capture/overlay, accessibility/IME, app-cloning), and for integrity checks state which ones your resign would trip. Note whether each check is plain-text (found this pass) or inferred behind obfuscation (then cite `references/anti-analysis.md` and keep `[I]`/`[U]` markers), and before calling a check neutralized, enumerate every consumer of its verdict (xrefs) so you don't miss a redundant or watchdog sink. Cross-check each conclusion against the KB and cite the article when it agrees; record findings in the case notes.
