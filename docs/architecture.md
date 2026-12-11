# Architecture & Layout

Technical overview of how iDroid runs unmodified iOS user space on Android, how the Android
app and links are structured, and where everything lives in the repository.

## Core design

- **`ikernel` plays XNU.** `ikernel` (`kernel/`, static C++20 arm64 binary) maps the
  firmware's dyld shared cache, `dyld`, and the target Mach-O executable, then enters guest
  code. Every `svc #0x80` the guest executes is trapped by a `seccomp` filter keyed on the
  instruction's address and answered by `ikernel`: BSD system calls, Mach traps, Mach IPC
  (ports, rights, messages, port sets, MIG requests to kernel objects), `kqueue`/`kevent`,
  the pthread workqueue, and IOKit.
- **Each iOS process is a Linux process**, created by `fork`. The kernel state shared across
  processes (ports, messages, the process table, IOSurfaces, memory entries) lives in a
  single shared memory arena.
- **One-time shared cache preparation (`fwprep cache`).** Ahead of boots, the dyld shared
  cache is rebased at slide 0 with thread-pointer reads rewritten. `arm64e` code runs with
  pointer-authentication keys switched off (requires Linux 5.13+ on CPUs with PAuth; Linux
  5.10 suffices on CPUs without PAuth), so signed pointers behave as plain pointers. Where a
  processor lacks Armv8.3 features (RCpc, JSCVT, PAuth), authenticated branches and loads
  are rewritten to plain forms (and `LDAPR` to `LDAR` when RCpc is absent); remaining
  unsupported instructions trap and are handled in software by `ikernel` (`isa_compat.cpp`,
  experimental).
- **Hardware is described, not emulated.** The IOKit registry is generated from the phone's
  own device tree (`fwprep registry`). Without GPU acceleration, the display is a
  framebuffer service that Core Animation's software renderer draws into; touch, buttons,
  the ring/silent switch, the phone's accelerometer, gyroscope and magnetometer, and the
  device motion and device orientation its motion coprocessor would report are HID event
  services. With GPU acceleration, Metal runs over Vulkan on the phone's GPU
  ([gpu/README.md](../gpu/README.md)). Speaker output is handled by iDroid's own driver
  inside iOS (`guest/audio`), loaded by iOS's audio server as a third-party plugin.
- **The Android app is the phone.** The app packages `ikernel` (and `fwprep` / `gpu-host`
  where built) as native libraries under `lib/arm64/`, stores the firmware in its private
  data directory, boots `launchd` when opened, presents the screen, and plays audio. Every
  iOS process is a child of the app's process, with its UID, inside its sandbox.

## Firmware preparation (`tools/fwprep`)

`tools/fwprep` (Go, with cgo for LZFSE) is the single implementation of every firmware
preparation step, compiled both as `libfwprep.so` for the Android app and as a host binary
(`build/host/fwprep`) for computer-side scripts:

1. **Firmware download / import (`SetupActivity`, `FirmwareDownload.java`).** The app
   downloads the three IPSW members it needs (the device tree, the System volume, and the OS
   cryptex — ~11 GB) from Apple's CDN via HTTP byte ranges, resumable and verified against
   the ZIP's CRCs, into `files/firmware/` (or reads them directly from a local IPSW on the
   phone).
2. **Unpacking (`fwprep install`).** Reads the APFS images directly out of the AEA archives
   (using the key from the URL Apple embeds in them) and unpacks the System volume and OS
   cryptex into the root directory.
3. **Shared cache (`fwprep cache`).** Rebases at slide 0, rewrites thread-pointer accesses
   and ISA compatibility instructions (`-ldar`, `-nopauth`), and applies `codePatches`
   defined in `tools/fwprep/cache.go`.
4. **IOKit registry (`fwprep registry`).** Compiles the device tree into
   `System/Library/Caches/idroid/registry.bin`. The app refreshes older registries at boot.
   For local IPSW installs without a retained tree, fwprep updates the battery and motion
   sensor services in the existing registry and leaves the Data volume in place.
5. **Data volume (`fwprep data`).** Creates what a restore leaves on an iPhone: Data volume
   directories, persona manifest, finished Setup Assistant state, missing-hardware daemons
   disabled, lock screen switched off (`SBDontLockEver` as a managed preference; keep it
   with `-lockscreen` / `IDROID_LOCKSCREEN=1`), and the sparse APFS disk image formatted by
   the firmware's own `newfs_apfs` (what `/dev/disk0s1` reads as for boot-time `fsck`; the
   files themselves live in the root directory).
6. **Launchd jobs (`fwprep job`).** Registers iDroid's own guest daemons into the firmware's
   `launchd` job cache (`/System/Library/xpc/launchd.plist`).

### A second device: Apple Watch (experimental)

`fwprep install -device Watch7,1` makes a root out of watchOS 27.2 (24S118) for an Apple
Watch Series 9 the same way. What differs is the firmware's, and fwprep and ikernel take it
from the firmware, not from a switch:

- **No OS cryptex.** The shared cache is on the System volume; `ikernel` looks for it in
  the cryptex first and then there. The code patches are chosen by the cache's UUID.
- **Identity.** `fwprep registry` writes `System/Library/Caches/idroid/identity` (model,
  board, system version, panel) beside the registry for a root that is not the phone's;
  `ikernel` answers `sysctl` and sizes the framebuffer from it, and is the phone without it.
  The panel's shape reaches the app too: the GPU's host draws the guest's panel size
  (`Gpu.java` passes the identity's `panel_width`/`panel_height` as `--mode`), and
  `PanelView` lays the panel out by the size the display link's pictures carry
  (`DisplayLink.frameSize`), which is that mode's: under hardware rendering the pictures go
  to the layer, not through the link's frames, so the view's bitmap never sees them. A
  watch's case keeps its own geometry (`WatchCase`), so its layout ignores the host's size.
- **No personas.** A watch's `launchd` spawns nothing into a persona; a process without one
  is in the system persona there.
- **Carousel, not SpringBoard**, is kept in the job cache; setup (pairing with a phone) is
  skipped with the firmware's own `ForceNoBuddy`.

The watch's faces need Metal (without a device NanoTimeKit shows a fallback face): the watch
draws through the GPU's host as the phone does, where the host takes the phone's GPU, with the
Metal bundle linked once more for watchOS (`scripts/build-gpu.sh`, `gpu/bundle/compat/watch`);
on the CPU elsewhere. It is told it runs on its battery (a watch that charges shows Nightstand
mode when left alone) unless Settings says it is on its charger.

In the app, `Device` names the two devices; the watch's root, firmware and logs are under
`files/watch/`, the phone's where they always were, and the settings switch between them
(one runs at a time). The watch's panel is drawn a whole number of times its
own pixels inside a case (`WatchCase`), whose Digital Crown turns under a finger: the panel
link's `IDCR` message, which ikernel hands on as a scroll event.

## Hardware rendering

On devices with a supported Vulkan driver, Metal commands go through
[reims-vgpu](https://github.com/steelbrain/reims-vgpu) and `metal2vulkan` to Vulkan,
presenting each swap's surface via `AHardwareBuffer` straight to the app's layer with no
copy, at the screen's refresh rate. When the APK is built after `scripts/gpu-sources.sh` and
`scripts/build-gpu.sh`, the app carries `libgpuhost.so`, `libreims_vgpu.so`,
`libreims_vgpu_compile.so`, and `reims-graphics.bundle` and starts `gpu-host` automatically
(`Gpu.java`); otherwise it falls back to CPU rendering.

See [gpu/README.md](../gpu/README.md) for the GPU architecture, build/test instructions, and
benchmarking, and [docs/gpu/README.md](gpu/README.md) for driver workaround deep dives.

## The Android app (`app/`)

`app/` (package `dev.idroid.panel`, plain Java + JNI, built without Gradle via
`scripts/build-apk.sh`):

- **Display & input (`PanelView.java`, `DisplayLink.java`, `PanelLink.java`).** Shows the
  panel full-screen under Android's hidden system bars and around camera cutouts (sized as
  large as fits when aspect ratios differ). There are no on-screen hardware buttons:
  Android's volume keys map to iOS's volume keys, Android's ringer mode is the position of
  iOS's ring/silent switch (silent or vibrate is silent), and with no lock screen the side
  button does not lock (tapping wakes the panel if iOS turns it off). Edge swipes forward
  directly to iOS (Home, Control Center); Android briefly overlays system bars when a swipe
  starts at an edge.
  Android's back is iOS's where iOS has a use for it: a back gesture from the left edge is
  iOS's own back swipe (followed as the finger moves from Android 14, which tells the app of
  the gesture; before that only the middle of the edge, kept from Android, is iOS's), and one
  from the right edge, or the back button, is iOS's Home: Android gives a back to the app on
  every phone, which it does not do with a swipe up from the bottom. Before Android 14 the
  edge is the one the panel saw the touch come down at before Android took it. The whole
  right edge is Android's for this, so an iOS app's own swipe from that edge (Safari's
  forward) does not reach it.
- **Motion sensors (`MotionSensors.java`).** Android's accelerometer, gyroscope and
  magnetometer, each turned on while iOS wants it (CMMotionManager's updates, through the
  sensors' HID services in `backboardd`) at the rate it asks for; samples go over the panel
  link in iOS's units and with their times. What the iPhone's motion coprocessor would work
  out comes from Android's sensor fusion: device motion (attitude from the game rotation
  vector, rotation rate, user acceleration), which `locationd` reads through IOHIDLib's
  FastPath from a latest sample shared between processes, and which way up the phone is
  held (from gravity, sent when it changes), from which `locationd` tells `backboardd` how
  to turn the screen. `locationd` is enabled again for this (on a phone only: a watch's
  registry has no motion services).
- **Audio (`AudioLink.java`).** Plays speaker audio from the audio link through an Android
  `AudioTrack` while the app is on screen. iOS controls its own volume with the volume keys,
  and Android's media volume scales on top.
- **Haptics (`HapticLink.java`).** iOS synthesizes its haptics as a waveform and plays it on an
  audio device with the UID `Actuator`, which the speaker's driver has too (`guest/audio`). The
  driver opens `/dev/idroid-haptic` while iOS runs that device, and `ikernel` connects it to
  the app's `haptic.sock`. `HapticDetector` finds the taps and the vibrations in the
  waveform, and `Haptics` plays them on the device's motor. Taps can use OPPO's linear motor
  effects or RichTap on devices without Android click and tick primitives. Sustained vibrations
  use Android's vibrator. iOS's haptic server starts once
  `AHSFirmwareReadyNotifier` is in the IOKit registry (`add_haptics` in `kernel/iokit.cpp`).
- **Battery (`BatteryLink.java`).** Sends Android's battery readings over an app-private Unix
  socket. The kernel checks the peer UID and waits up to two seconds for a valid initial report
  when the app configures the socket. IOKit reads one report per request and notifies clients
  with active registrations when the gauge changes.
- **Boot screen & icon (`BootAnimation.java`, `tools/gen_logo.py`).** While iOS has no frame
  yet, displays the iDroid logo (an Android robot with an apple on its belly).
  `BootAnimation.java` animates the robot tipping its head open and the apple hopping in,
  currently disabled (`PanelView.ANIMATE`) so 60 FPS redraws do not compete for CPU during
  iOS boot. `tools/gen_logo.py` generates the launcher icon vectors and
  `assets/idroid-logo.svg`.
- **IPA installer (`InstallActivity.java`, `Installer.java`, `guest/installer/`).** Sharing
  or opening an `.ipa` with iDroid ("Install in iOS") unpacks the `.app` into an inbox in
  the root; the guest daemon `dev.idroid.installd` (`guest/installer/idroid-installd.m`)
  creates its containers, moves it in, and triggers an app database rebuild so it appears on
  the last Home Screen page. Only unencrypted apps run (App Store downloads are encrypted).

## Guest networking

Guest networking (`kernel/bsd_net.cpp`, `guest/dns/idroid-dns.c`) uses Android sockets and
the app's network access:

- Outbound access is enabled by default for every guest app and background service,
  including daemons started before an app is opened.
- The optional `idroid-dns` daemon answers `Network.framework` address lookups through
  Android's resolver (IPv4 only). `Network.framework` sees a single interface; network
  changes are not signalled yet.
- Listening sockets accept connections from the device itself only (loopback), so firmware
  services that bind every interface (`lockdownd`, remote pairing) are not exposed on the
  Android device's network.
- WebKit Networking falls back to TCP for HTTPS: IPv4 UDP port 443 attempts via `connectx`
  return `ENETUNREACH` because QUIC path migration requires NECP flow registrations not yet
  implemented in `ikernel`.

## Host links (panel & audio)

- **Panel link (`kernel/hostlink.h`).** A TCP socket on `127.0.0.1:27042` served by the
  guest process owning the framebuffer (`backboardd`). Frames (when the picture changes, at
  most 30 FPS on the CPU path), panel power state and the motion sensors' rates go out;
  touches, button events and sensor samples come in. Serves multiple clients simultaneously
  (both the Android app and `tools/panel.py`).
- **Audio link.** A second TCP socket on `127.0.0.1:27043`. The driver in iOS's audio server
  (`guest/audio/idroid_audio.c`: an `AudioServerPlugIn` exposing an output device named
  `Speaker`, matching the firmware's built-in speaker routing) writes each mixed cycle to
  `/dev/idroid-audio` (a synthetic device exposed by `ikernel`), which streams 16-bit stereo
  48 kHz PCM to connected clients only while audio is playing. Everything above the driver
  (sessions, routing, volume, mixing) is unmodified iOS.

## Repository layout

| Path | What |
| --- | --- |
| `kernel/` | `ikernel` (C++20, static, Android arm64) |
| `kernel/entry.S`, `signals.cpp` | entering guest code; the signal path (`x18` and `TPIDR_EL0` switching) |
| `kernel/loader.cpp`, `commpage.cpp` | shared cache, `dyld`, executable, initial stack, commpages |
| `kernel/trap.cpp`, `bsd*.cpp`, `mach.cpp` | trap dispatch; BSD calls, `sysctl`, `proc_info`; Mach traps |
| `kernel/ipc.cpp`, `mig.cpp` | ports, rights, messages, port sets, timers; MIG routines of kernel objects |
| `kernel/threads.cpp`, `kevent.cpp` | pthreads, the workqueue, semaphores; `kqueue`, `kevent`, workloops |
| `kernel/proc.cpp`, `shm.cpp`, `vm.cpp`, `memobj.cpp` | processes; the shared arena and its locks; the guest address space; memory entries |
| `kernel/iokit.cpp`, `iosurface.cpp`, `hostlink.cpp` | IOKit registry and user clients (framebuffer, HID, keybag); IOSurface; the panel link and the audio link |
| `kernel/isa_compat.cpp`, `codesign.cpp`, `gpu.cpp` | software fallbacks for missing Armv8.3 instructions; code-signing stubs; GPU IOKit transport |
| `kernel/gen/` | trap and MIG routine names, generated from XNU's tables (`tools/gen_*_names.py`) |
| `fw/` | `isa_census.py` (which instructions the firmware's cache uses) |
| `tools/fwprep/` | firmware preparation (Go), on device and host alike: AEA/APFS extraction, shared cache (`cache.go`), IOKit registry (`registry.go`), Data volume (`data.go`), launchd job cache (`launchd.go`); built by `scripts/build-fwprep.sh` |
| `tools/` | `panel.py` (panel and audio link client), `display-relay.c`, `gen_logo.py`, `gen_mig_names.py`, `gen_trap_names.py` |
| `guest/audio/` | speaker and actuator driver loaded by iOS's audio server (built with the iOS SDK, `arm64e`) |
| `guest/dns/` | IPv4 DNS bridge daemon (`idroid-dns`) for `Network.framework` (`scripts/build-dns.sh`) |
| `guest/installer/` | IPA installer daemon inside iOS (`scripts/build-installer.sh`) |
| `gpu/` | hardware rendering: `gpu-host`, patches to `reims-vgpu` and `metal2vulkan`, Metal bundle compat stubs, device records, tests & perf scripts ([gpu/README.md](../gpu/README.md)) |
| `app/` | the Android app (`dev.idroid.panel`, plain Java + JNI) |
| `scripts/` | build, run, boot, demo, test, and symbolication scripts; `device.sh` defines `IDROID_TARGET` (`shell`, `app` or `local`) |
| `tests/guest/` | self-checking test programs that run as iOS processes (built with the iOS SDK, `arm64e`) |
| `tests/host/` | tests of `ikernel`'s own parts, run on the device |
| `docs/` | developer documentation and GPU engineering notes |
| `site/` | the website, [idroid.run](https://idroid.run/), published to GitHub Pages by `.github/workflows/site.yml` on pushes to `main` |
| `spikes/p0probe.c` | checks what a host allows (seccomp traps, PAuth keys, etc.) |
| `work/` *(ignored)* | firmware, root file system, prepared cache; under `work/src`, Apple's open sources for reference (`kernel/gen/` was made from [xnu](https://github.com/apple-oss-distributions/xnu) at `xnu-12377.1.9`) and `reims-vgpu`/`metal2vulkan` working copies |
| `build/` *(ignored)* | all build outputs |
