# PS202 Root Toolkit

## So you bought an “original” R36S...

You ordered an R36S because the listing was extremely convincing, the product photos looked legitimate, and online marketplaces would obviously never describe a clone as the real thing.

Then it arrived.

It booted Android 4.4.2. ADB called it `PS202`. Inside was a MediaTek MT6572. ArkOS was nowhere to be found. Your “original R36S” turned out to be a tiny Android console wearing an R36S costume.

**I got you covered.**

PS202 Root Toolkit installs verified persistent root on the tested Android PS202 clone while preserving the device’s original `run-as`, kernel and recovery. It also creates a full local backup before it writes anything important.

The repository contains **no console firmware, no boot images, no recovery images and no files dumped from a retail device**. Every boot image used by the toolkit is read directly from the connected console and patched locally for that same console.

## What it does

The toolkit can:

- install persistent root;
- verify that root survives a full reboot;
- create a full critical eMMC backup;
- restore the original boot image saved from that exact device;
- show the current root and `run-as` status;
- run on Windows and Linux;
- download Google Platform Tools automatically;
- download portable Python automatically on Windows when Python is missing.

Persistent root is installed in the boot ramdisk:

```text
/sbin       root:root 0755
/sbin/su    root:root 6755
```

After reboot, both commands must return `uid=0(root)`:

```text
/sbin/su -c id
su -c id
```

## Supported device

This release intentionally supports only the firmware that was physically tested:

| Property | Expected value |
|---|---|
| ADB model | `PS202` |
| Android | `4.4.2` |
| ABI | `armeabi-v7a` |
| SoC | MediaTek `MT6572` |
| Stock boot SHA-256 | `1BBC46FF83DA7C952CA527591A675A8030B1B837963499B1B7B0A9015C42B6EC` |
| Stock recovery SHA-256 | `6205CACA04C7006EC944CFCDA7BCE876F0FB699BDC7A5FB09DBF17AE113AEBDF` |
| Stock run-as SHA-256 | `32781E90661563437A04DAD08C83E76AA58B8390BAB368C65C049A68911CD36B` |

The toolkit stops before flashing when these checks do not match. Similar-looking clones can use different boards, partition layouts and firmware. “It looks exactly the same” is not a firmware compatibility standard, unfortunately.

## Before starting

You need:

- the PS202 console powered on;
- a working USB data cable;
- USB debugging enabled;
- the computer authorized on the Android debugging prompt;
- at least 120 MB of free space on the console’s internal storage;
- enough free disk space on the computer for backups;
- an internet connection the first time ADB must be downloaded.

Linux also needs Python 3.9 or newer. Windows downloads a portable Python automatically when necessary.

## Windows

Extract the repository and double-click:

```text
START-WINDOWS.cmd
```

The menu appears automatically.

Advanced direct usage:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\PS202-Root.ps1 -Action install
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\PS202-Root.ps1 -Action verify
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\PS202-Root.ps1 -Action backup
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\PS202-Root.ps1 -Action restore
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\PS202-Root.ps1 -Action status
```

## Linux

Extract the repository and run:

```bash
bash START-LINUX.sh
```

Advanced direct usage:

```bash
bash ps202-root.sh install
bash ps202-root.sh verify
bash ps202-root.sh backup
bash ps202-root.sh restore
bash ps202-root.sh status
```

When multiple ADB devices are connected:

```bash
bash ps202-root.sh install --serial 0123456789ABCDEF
```

## Menu

```text
1. Install persistent root
2. Verify persistent root
3. Create a full device backup
4. Restore stock boot and remove root
5. Show device status
Q. Quit
```

## Installation sequence

The installer performs the following sequence:

1. verifies every bundled payload by SHA-256;
2. downloads ADB when it is not already installed;
3. verifies model, Android version, ABI and MediaTek platform;
4. pulls `run-as` and `platform.xml` directly from the console;
5. checks that both files match the tested stock firmware;
6. temporarily replaces `run-as` with the read-only eMMC dumper through Dirty COW;
7. creates a 57,933,824-byte critical eMMC dump;
8. immediately restores stock `run-as` and verifies its file capabilities;
9. extracts boot and recovery from the console’s own dump;
10. verifies the recovery hash and boot structure;
11. stores the original stock boot outside Git tracking under `backups/<serial>/`;
12. patches the console’s own boot locally;
13. keeps the kernel byte-for-byte unchanged;
14. adds the bundled static ARM `su` to the ramdisk;
15. sets `/sbin` to `0755` and `/sbin/su` to `6755`;
16. verifies the generated boot image before flashing;
17. temporarily activates the verified boot writer through Dirty COW;
18. compares the current boot byte-for-byte with the image just dumped from the same console;
19. writes exactly 6 MiB only after the user types `ROOT`;
20. verifies the written image byte-for-byte;
21. restores and verifies stock `run-as` again;
22. reboots only after the user types `REBOOT`;
23. waits for Android to complete startup;
24. verifies `/sbin/su -c id`, `su -c id` and stock `run-as`.

Success is reported only after the post-reboot commands return `uid=0(root)`.

## Backups

Each operation creates a timestamped folder under:

```text
output/
```

The first stock backup for each device is also stored under:

```text
backups/<ADB serial>/
```

These folders are excluded by `.gitignore`. They are created locally and must never be committed.

The stock backup is required for safe root removal. The restore action refuses to guess or download a replacement boot image.

Keep at least two copies of the backup on different drives.

## Why firmware is not included

Because redistributing a device dump is unnecessary, legally questionable and technically reckless.

More importantly, flashing one console’s boot image onto another revision is an excellent way to turn a functioning handheld into an unusually shaped paperweight.

This toolkit therefore distributes only the tooling and small ARM payloads needed to read, verify and patch the connected device. Boot, recovery, `run-as`, `platform.xml` and the critical eMMC region always come from the user’s own console.

## Root security model

The installed `su` has no authorization application and no confirmation dialog. Any local process capable of executing `su` can request UID 0.

That is convenient on a dedicated retro handheld and a terrible security design for a phone containing banking applications, private messages and your entire digital life. Do not use this toolkit on anything except the intended PS202 console.

## Root removal

Choose:

```text
4. Restore stock boot and remove root
```

The toolkit:

1. creates another full backup of the current rooted state;
2. finds the original stock boot saved for the same ADB serial;
3. verifies its known stock hash;
4. compares the current rooted boot with the fresh device dump;
5. restores the device’s own saved stock boot;
6. restores stock `run-as`;
7. reboots;
8. confirms that `su` no longer returns root.

If the original backup is missing, restoration is blocked. This is deliberate.

## Common failures

### No ADB device found

Use a data-capable USB cable, enable USB debugging and accept the authorization prompt on the console.

### More than one ADB device is connected

Disconnect the other devices or use `--serial`.

### Unsupported boot or recovery

Your console uses a different firmware revision. Do not bypass the check and do not flash an image from another unit.

### `run-as` is not stock

Do not reboot while a temporary replacement is active. Restore the original `run-as` before continuing.

### The backup cannot fit on internal storage

Free at least 120 MB on the console’s internal storage and run the toolkit again.

### Linux cannot find Python

Install Python 3.9 or newer using your distribution’s package manager.

## Repository contents

```text
PS202-Root-Toolkit/
├── START-WINDOWS.cmd
├── START-LINUX.sh
├── PS202-Root.ps1
├── ps202-root.sh
├── tools/
│   └── ps202_toolkit.py
├── payloads/
│   ├── dcow-ps202-armv7
│   ├── getcap-run-as-armv7
│   ├── run-as-root-boot-writer
│   ├── run-as-root-dumper-v7
│   └── su-armv7
├── .github/
│   └── workflows/
│       └── validate.yml
├── README.md
├── SECURITY.md
├── LICENSE
├── SHA256SUMS.txt
├── .gitignore
└── .gitattributes
```

There are deliberately no `.img`, `.bin`, firmware dumps, release diaries, internal checklists or development-history files in the repository.

## License

Original toolkit source code is licensed under **GNU General Public License v3.0 only**. See `LICENSE`.

## Disclaimer

This software modifies the boot partition of a real device. A power loss, unsupported firmware, damaged storage, cable failure or user modification can cause data loss or an unbootable console.

You are responsible for the hardware you connect and the backups you keep. The toolkit is intentionally conservative, but “conservative boot-partition writer” is still a boot-partition writer.
