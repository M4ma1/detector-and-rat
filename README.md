# Anti-fraud detection: test harness

Two small Android apps to try the detection ideas on a real phone and see what
each check actually reports and which permissions the OS asks for.

- `detector-app/` — the "our SDK" side. Three screens.
- `rat-sim/` — a benign tool that triggers the OS capabilities malware abuses,
  so the detector lights up. It reads no data and talks to no network.

## Build

Each folder is a separate Android Studio project.

1. Android Studio -> Open -> pick `detector-app` (then again for `rat-sim`).
2. Let Gradle sync. If it says the Gradle wrapper is missing, accept Studio's
   offer to generate it, or run `gradle wrapper` once in the folder.
3. Run on a device with Android 14+ (Android 15 for the screen-recording
   callback). A physical phone shows far more than the emulator.

Install both APKs on the same phone.

## detector-app — three screens

### Screen 1: live signals (main)
Refreshes every second, no prompt for most of it:
- Touch verdict bar: reads deviceId, the 0x800 accessibility bit, the virtual
  flag, obscured flags and pressure -> INJECTED vs real finger.
- Accessibility services, call mode, mic/camera, displays, ADB, special access
  (notif listeners / device admins / default SMS), USAGE (last 5 opened apps +
  foreground services), suspicious third-party apps (with risky perms listed),
  cert + dex fingerprint and granted perms for the watched package.
- FLAG_SECURE toggle and the Android 15 screen-recording callback.
- Flags ([!]) and flagged `true` values render in red.

### Screen 2: Integrity / Pay attestation
In-app backend (`FakeBackend`) issues a fresh nonce + server-chosen code
regions, the app measures its own code, signs nonce+measurement+txn with an
Android Key Attestation key, and the backend returns ALLOW / REVIEW / BLOCK.
A WebView shows the full client<->backend transcript. Toggles: Code measure,
HW attest, Self-checks, Sim tamper. PAY runs it once; ITERABLE runs the
self-checksum + hook/debugger loop every 1.5s. Nothing leaves the device.

### Screen 3: Hash benchmark
Hashes every installed app's signing cert and classes.dex in MD5, SHA-1,
SHA-256 and SHA-512 (the hash set threat-intel feeds publish as IOCs), and
times it. Reports apps seen / hashed / skipped, bytes hashed, hashing (CPU)
time with ms-per-app, APK-read time, wall total, a per-algorithm breakdown,
the 10 slowest apps, and (toggle) every app's full hash set. Read time and
hash time are measured separately because on a real device the I/O of reading
each dex, not the digest maths, is usually the wall you hit first.

## rat-sim — test triggers

| Step | In rat-sim | Watch in detector (screen 1) |
| --- | --- | --- |
| Injected touch | Enable "RAT Input" in Accessibility, press "Inject tap in 5s", switch to detector | Tap bar red: INJECTED devId=-1 a11yBit=true |
| Real touch | - | Tap the bar yourself: real finger |
| Accessibility | Enable / disable "RAT Input" | ACCESSIBILITY lists it with [!] gestures=true |
| Overlay | "Toggle overlay bubble" (grant draw-over) | touches near it show obscured=true |
| Screen capture | "Start screen capture", accept consent | SCREEN RECORDING: VISIBLE [!] (Android 15+) |
| Risky app | just installed | APPS flags com.example.ratsim + cert/dex hash + perms |
| Call | make any call (cellular or VoIP) | CALL: MODE_IN_CALL / MODE_IN_COMMUNICATION |
| ADB | dev mode / adb tcpip on | ADB: ... [!] |

Toggle FLAG_SECURE in the detector, then capture its screen from rat-sim: the
detector's window goes black in the recording.

rat-sim only *declares* SMS/phone/install permissions so the detector sees a
risky combination; it never uses them. Accessibility, overlay and capture are
each enabled by hand.

## Honest gaps

- Play Integrity verdicts need Play Console registration + a server; a
  sideloaded debug build gets "unrecognized". Hardware Key Attestation (used on
  screen 2) works without Play.
- Screen 2's measurement is over the on-disk APK, not in-memory .text via
  native; the backend checks signature + nonce-binding + hardware flag rather
  than validating the full attestation chain to the Google root. Both are the
  production-grade versions to swap in.
- iOS checks live in a separate Swift project.
- Could not compile in the writing environment (Linux VM, no Android SDK), so
  expect the odd fix on first Gradle sync.
