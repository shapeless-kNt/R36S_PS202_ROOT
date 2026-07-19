import argparse
import gzip
import hashlib
import os
import platform
import shutil
import stat
import struct
import subprocess
import sys
import time
import urllib.request
import zipfile
from pathlib import Path

PAYLOAD_HASHES = {
    "dcow-ps202-armv7": "05AC2EF0A6FE048F97DE4F25414CA6F9F206B8CB3BF180BA6B4AD53DDD6AC102",
    "getcap-run-as-armv7": "43E17CF3615194E4A7C3C00B3DE45191A12D3D1EE35A68D0C1514F3C015DBF2D",
    "run-as-root-boot-writer": "C48995778D83FA1A3F5BC7675347459B7D2F61EC382EFBE8B8162EEE5E7DE978",
    "run-as-root-dumper-v7": "45F6ADD6AA046DBE3F8711DF764A329FF1FE11732CA17649CEE19197624C616E",
    "su-armv7": "AE23E7892CB532FCEA974BE34D70F4F22D416D3BB8E601A5B5E86A3F06E98EB2",
}

RUN_AS_HASH = "32781E90661563437A04DAD08C83E76AA58B8390BAB368C65C049A68911CD36B"
PLATFORM_HASH = "3BCD5D45ECD6FCAB265BEC1627FF21010EAF55C26712DA3F57B9538BF4C9E92D"
BOOT_STOCK_HASH = "1BBC46FF83DA7C952CA527591A675A8030B1B837963499B1B7B0A9015C42B6EC"
BOOT_V1_HASH = "04D6CF33E39E5D425ED2CD8B644EA111FB813B991A83E21D8A8827C5F10F2DE6"
BOOT_V2_HASH = "7BAE5EBEF2B0CCCFEFCFD6416DC1B9A0A7142FB32763E99130778D5EED405E3D"
RECOVERY_HASH = "6205CACA04C7006EC944CFCDA7BCE876F0FB699BDC7A5FB09DBF17AE113AEBDF"
CRITICAL_SIZE = 57933824
BOOT_OFFSET = 30932992
RECOVERY_OFFSET = 37224448
IMAGE_SIZE = 6291456
SU_HASH = PAYLOAD_HASHES["su-armv7"]


def align(value, unit):
    return (value + unit - 1) // unit * unit


def sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as stream:
        while True:
            block = stream.read(1024 * 1024)
            if not block:
                break
            digest.update(block)
    return digest.hexdigest().upper()


def parse_newc(blob):
    entries = []
    position = 0
    while True:
        if blob[position:position + 6] != b"070701":
            raise RuntimeError(f"Invalid newc header at offset {position}")
        header = blob[position:position + 110]
        fields = [int(header[6 + index * 8:14 + index * 8], 16) for index in range(13)]
        size = fields[6]
        name_size = fields[11]
        name_start = position + 110
        name_data = blob[name_start:name_start + name_size]
        if len(name_data) != name_size or not name_data.endswith(b"\0"):
            raise RuntimeError("Invalid newc filename")
        name = name_data[:-1].decode("utf-8", "surrogateescape")
        data_start = align(name_start + name_size, 4)
        data = blob[data_start:data_start + size]
        if len(data) != size:
            raise RuntimeError("Invalid newc file data")
        next_position = align(data_start + size, 4)
        entries.append({"position": position, "fields": fields, "name": name, "data": data, "next": next_position})
        position = next_position
        if name == "TRAILER!!!":
            break
    return entries


def build_newc_entry(fields, name, data):
    name_data = name.encode("utf-8", "surrogateescape") + b"\0"
    values = list(fields)
    values[6] = len(data)
    values[11] = len(name_data)
    header = b"070701" + b"".join(f"{value & 0xffffffff:08x}".encode("ascii") for value in values)
    output = bytearray(header)
    output.extend(name_data)
    output.extend(b"\0" * ((4 - len(output) % 4) % 4))
    output.extend(data)
    output.extend(b"\0" * ((4 - len(output) % 4) % 4))
    return bytes(output)


def boot_layout(image):
    if len(image) != IMAGE_SIZE or image[:8] != b"ANDROID!":
        raise RuntimeError("Unsupported boot image size or magic")
    kernel_size = struct.unpack_from("<I", image, 8)[0]
    ramdisk_size = struct.unpack_from("<I", image, 16)[0]
    second_size = struct.unpack_from("<I", image, 24)[0]
    page_size = struct.unpack_from("<I", image, 36)[0]
    dt_size = struct.unpack_from("<I", image, 40)[0]
    if page_size not in (2048, 4096, 8192, 16384):
        raise RuntimeError(f"Unsupported boot page size: {page_size}")
    ramdisk_offset = page_size + align(kernel_size, page_size)
    old_ramdisk_end = align(ramdisk_offset + ramdisk_size, page_size)
    second_end = align(old_ramdisk_end + second_size, page_size)
    used_end = align(second_end + dt_size, page_size)
    if used_end > len(image):
        raise RuntimeError("Boot sections exceed the partition image")
    return {
        "kernel_size": kernel_size,
        "ramdisk_size": ramdisk_size,
        "second_size": second_size,
        "page_size": page_size,
        "dt_size": dt_size,
        "ramdisk_offset": ramdisk_offset,
        "old_ramdisk_end": old_ramdisk_end,
        "used_end": used_end,
    }


def unpack_ramdisk(image, layout):
    start = layout["ramdisk_offset"]
    ramdisk = image[start:start + layout["ramdisk_size"]]
    if len(ramdisk) < 512 or ramdisk[:4] != bytes.fromhex("88168858"):
        raise RuntimeError("Unsupported MediaTek ramdisk wrapper")
    wrapped_size = struct.unpack_from("<I", ramdisk, 4)[0]
    if wrapped_size != len(ramdisk) - 512:
        raise RuntimeError("Invalid MediaTek ramdisk length")
    try:
        cpio = gzip.decompress(ramdisk[512:])
    except Exception as error:
        raise RuntimeError(f"Ramdisk decompression failed: {error}") from error
    return ramdisk, cpio


def inspect_boot(path):
    image = Path(path).read_bytes()
    layout = boot_layout(image)
    ramdisk, cpio = unpack_ramdisk(image, layout)
    entries = parse_newc(cpio)
    sbin_mode = ""
    su_mode = ""
    su_hash = ""
    su_present = "0"
    for entry in entries:
        normalized = entry["name"][2:] if entry["name"].startswith("./") else entry["name"]
        if normalized == "sbin":
            sbin_mode = f"{entry['fields'][1] & 0o7777:04o}"
        if normalized == "sbin/su":
            su_present = "1"
            su_mode = f"{entry['fields'][1] & 0o7777:04o}"
            su_hash = hashlib.sha256(entry["data"]).hexdigest().upper()
    kernel_start = layout["page_size"]
    kernel_end = kernel_start + layout["kernel_size"]
    return {
        "BOOT_SHA256": hashlib.sha256(image).hexdigest().upper(),
        "KERNEL_SHA256": hashlib.sha256(image[kernel_start:kernel_end]).hexdigest().upper(),
        "RAMDISK_SIZE": str(len(ramdisk)),
        "SBIN_MODE": sbin_mode,
        "SU_PRESENT": su_present,
        "SU_MODE": su_mode,
        "SU_SHA256": su_hash,
    }


def patch_boot(input_path, su_path, output_path):
    image = Path(input_path).read_bytes()
    su_data = Path(su_path).read_bytes()
    if hashlib.sha256(su_data).hexdigest().upper() != SU_HASH:
        raise RuntimeError("The bundled su payload failed its integrity check")
    layout = boot_layout(image)
    ramdisk, cpio_bytes = unpack_ramdisk(image, layout)
    cpio = bytearray(cpio_bytes)
    entries = parse_newc(cpio)
    sbin_entry = None
    su_entry = None
    trailer_entry = None
    max_inode = 0
    for entry in entries:
        max_inode = max(max_inode, entry["fields"][0])
        normalized = entry["name"][2:] if entry["name"].startswith("./") else entry["name"]
        if normalized == "sbin":
            sbin_entry = entry
        if normalized == "sbin/su":
            su_entry = entry
        if entry["name"] == "TRAILER!!!":
            trailer_entry = entry
    if sbin_entry is None or trailer_entry is None:
        raise RuntimeError("The ramdisk does not contain the required sbin structure")
    sbin_mode = (sbin_entry["fields"][1] & ~0o7777) | 0o755
    cpio[sbin_entry["position"] + 14:sbin_entry["position"] + 22] = f"{sbin_mode:08x}".encode("ascii")
    cpio[sbin_entry["position"] + 22:sbin_entry["position"] + 30] = b"00000000"
    cpio[sbin_entry["position"] + 30:sbin_entry["position"] + 38] = b"00000000"
    if su_entry is not None:
        if hashlib.sha256(su_entry["data"]).hexdigest().upper() != SU_HASH:
            raise RuntimeError("An unknown sbin/su already exists in the ramdisk")
        su_mode = (su_entry["fields"][1] & ~0o7777) | 0o6755
        cpio[su_entry["position"] + 14:su_entry["position"] + 22] = f"{su_mode:08x}".encode("ascii")
        cpio[su_entry["position"] + 22:su_entry["position"] + 30] = b"00000000"
        cpio[su_entry["position"] + 30:su_entry["position"] + 38] = b"00000000"
    else:
        fields = [max_inode + 1, stat.S_IFREG | 0o6755, 0, 0, 1, sbin_entry["fields"][5], len(su_data), 0, 0, 0, 0, len("sbin/su") + 1, 0]
        payload = build_newc_entry(fields, "sbin/su", su_data)
        position = trailer_entry["position"]
        cpio = cpio[:position] + payload + cpio[position:]
    compressed = gzip.compress(bytes(cpio), compresslevel=9, mtime=0)
    wrapper = bytearray(ramdisk[:512])
    struct.pack_into("<I", wrapper, 4, len(compressed))
    new_ramdisk = bytes(wrapper) + compressed
    header = bytearray(image[:layout["page_size"]])
    struct.pack_into("<I", header, 16, len(new_ramdisk))
    output = bytes(header) + image[layout["page_size"]:layout["ramdisk_offset"]] + new_ramdisk
    output += b"\0" * (align(len(output), layout["page_size"]) - len(output))
    output += image[layout["old_ramdisk_end"]:layout["used_end"]]
    if len(output) > len(image):
        raise RuntimeError("The patched boot image does not fit the original partition")
    output += b"\0" * (len(image) - len(output))
    Path(output_path).write_bytes(output)
    original_kernel = image[layout["page_size"]:layout["ramdisk_offset"]]
    patched_kernel = output[layout["page_size"]:layout["ramdisk_offset"]]
    if original_kernel != patched_kernel:
        raise RuntimeError("The kernel changed while rebuilding the boot image")
    info = inspect_boot(output_path)
    if info["SBIN_MODE"] != "0755" or info["SU_MODE"] != "6755" or info["SU_SHA256"] != SU_HASH:
        raise RuntimeError("The generated boot image failed its ramdisk verification")
    return info


class Toolkit:
    def __init__(self, args):
        self.args = args
        self.root = Path(__file__).resolve().parent.parent
        self.payloads = self.root / "payloads"
        self.cache = self.root / ".cache"
        self.output_root = Path(args.output).expanduser().resolve() if args.output else self.root / "output"
        self.backup_root = self.root / "backups"
        self.adb = None
        self.device = None
        self.run_dir = None
        self.log_file = None
        self.action = args.action

    def banner(self, title):
        print()
        print("=" * 48)
        print(title)
        print("=" * 48)

    def log(self, text=""):
        print(text)
        if self.log_file:
            with open(self.log_file, "a", encoding="utf-8") as stream:
                stream.write(str(text) + "\n")

    def verify_assets(self):
        print("Checking toolkit payloads...")
        for name, expected in PAYLOAD_HASHES.items():
            path = self.payloads / name
            if not path.is_file():
                raise RuntimeError(f"Missing payload: payloads/{name}")
            actual = sha256(path)
            if actual != expected:
                raise RuntimeError(f"Hash mismatch for payloads/{name}")
            print(f"payloads/{name} verified")

    def resolve_adb(self):
        executable = "adb.exe" if os.name == "nt" else "adb"
        candidates = []
        found = shutil.which(executable) or shutil.which("adb")
        if found:
            candidates.append(Path(found))
        if os.name == "nt" and os.environ.get("LOCALAPPDATA"):
            candidates.append(Path(os.environ["LOCALAPPDATA"]) / "Android" / "platform-tools" / "adb.exe")
        candidates.append(self.cache / "platform-tools" / executable)
        for candidate in candidates:
            if candidate.is_file():
                self.adb = str(candidate.resolve())
                return
        self.cache.mkdir(parents=True, exist_ok=True)
        if os.name == "nt":
            url = "https://dl.google.com/android/repository/platform-tools-latest-windows.zip"
            archive = self.cache / "platform-tools-latest-windows.zip"
        else:
            url = "https://dl.google.com/android/repository/platform-tools-latest-linux.zip"
            archive = self.cache / "platform-tools-latest-linux.zip"
        print("ADB was not found. Downloading Google Platform Tools...")
        urllib.request.urlretrieve(url, archive)
        target = self.cache / "platform-tools"
        if target.exists():
            shutil.rmtree(target)
        with zipfile.ZipFile(archive) as bundle:
            bundle.extractall(self.cache)
        adb_path = target / executable
        if not adb_path.is_file():
            raise RuntimeError("ADB was not found after extraction")
        if os.name != "nt":
            adb_path.chmod(adb_path.stat().st_mode | 0o755)
        self.adb = str(adb_path.resolve())

    def process(self, command, allow_failure=False, quiet=False):
        if not quiet:
            self.log()
            self.log("> " + " ".join(str(value) for value in command))
        result = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace")
        text = result.stdout.rstrip("\r\n")
        if text and not quiet:
            self.log(text)
        if result.returncode != 0 and not allow_failure:
            raise RuntimeError(f"Command failed with code {result.returncode}: {' '.join(str(value) for value in command)}")
        return result.returncode, text

    def adb_raw(self, arguments, allow_failure=False, quiet=False):
        return self.process([self.adb] + list(arguments), allow_failure, quiet)

    def adb_shell(self, command, allow_failure=False, quiet=False):
        return self.adb_raw(["-s", self.device, "shell", command], allow_failure, quiet)

    def push(self, local, remote):
        self.adb_raw(["-s", self.device, "push", str(local), remote])

    def pull(self, remote, local):
        local = Path(local)
        if local.exists():
            local.unlink()
        self.adb_raw(["-s", self.device, "pull", remote, str(local)])
        if not local.is_file():
            raise RuntimeError(f"ADB pull did not create {local}")

    def select_device(self):
        self.adb_raw(["start-server"], quiet=True)
        _, text = self.adb_raw(["devices"], quiet=True)
        devices = []
        for line in text.splitlines()[1:]:
            parts = line.split()
            if len(parts) >= 2 and parts[1] == "device":
                devices.append(parts[0])
        if self.args.serial:
            if self.args.serial not in devices:
                raise RuntimeError(f"The requested device {self.args.serial} is not connected and authorized")
            self.device = self.args.serial
            return
        if not devices:
            raise RuntimeError("No connected and authorized ADB device was found")
        if len(devices) > 1:
            raise RuntimeError("More than one ADB device is connected. Use --serial")
        self.device = devices[0]

    def prop(self, name):
        _, text = self.adb_shell(f"getprop {name}", allow_failure=True, quiet=True)
        return text.strip()

    def verify_device(self):
        print("Checking device identity...")
        model = self.prop("ro.product.model")
        release = self.prop("ro.build.version.release")
        abi = self.prop("ro.product.cpu.abi")
        chipset = self.prop("ro.mediatek.platform") or self.prop("ro.board.platform")
        self.log(f"Device serial: {self.device}")
        self.log(f"Model:         {model}")
        self.log(f"Android:       {release}")
        self.log(f"ABI:           {abi}")
        self.log(f"Platform:      {chipset}")
        if model != "PS202":
            raise RuntimeError(f"Unsupported model: {model}. Expected PS202")
        if release != "4.4.2":
            raise RuntimeError(f"Unsupported Android version: {release}. Expected 4.4.2")
        if not abi.startswith("armeabi-v7a"):
            raise RuntimeError(f"Unsupported ABI: {abi}. Expected armeabi-v7a")
        if chipset and "mt6572" not in chipset.lower():
            raise RuntimeError(f"Unsupported platform: {chipset}. Expected MT6572")

    def initialize_output(self):
        self.output_root.mkdir(parents=True, exist_ok=True)
        stamp = time.strftime("%Y%m%d-%H%M%S")
        self.run_dir = self.output_root / f"PS202-{self.action}-{stamp}"
        self.run_dir.mkdir(parents=True)
        self.log_file = self.run_dir / "operation.log"
        self.log(f"Action: {self.action}")
        self.log(f"Output: {self.run_dir}")

    def pull_run_as_stock(self, destination=None):
        destination = Path(destination or self.run_dir / "run-as.stock")
        self.pull("/system/bin/run-as", destination)
        actual = sha256(destination)
        self.log(f"run-as SHA256: {actual}")
        if destination.stat().st_size != 9440 or actual != RUN_AS_HASH:
            raise RuntimeError("The device run-as file is not the supported stock file")
        return destination

    def backup_basic(self):
        run_as = self.pull_run_as_stock(self.run_dir / "run-as.stock")
        platform_file = self.run_dir / "platform.xml"
        self.pull("/system/etc/permissions/platform.xml", platform_file)
        platform_hash = sha256(platform_file)
        self.log(f"platform.xml SHA256: {platform_hash}")
        if platform_hash != PLATFORM_HASH:
            raise RuntimeError("platform.xml does not match the supported firmware")
        return run_as

    def restore_run_as(self, remote_dcow, remote_stock, remote_getcap):
        for attempt in range(1, 6):
            self.log()
            self.log(f"run-as restore attempt {attempt}/5")
            self.adb_shell(f"{remote_dcow} {remote_stock} /system/bin/run-as", allow_failure=True)
            time.sleep(0.7)
            local = self.run_dir / f"run-as.restore-{attempt}"
            try:
                self.pull("/system/bin/run-as", local)
                actual = sha256(local)
                self.log(f"Restored run-as SHA256: {actual}")
                _, capability = self.adb_shell(remote_getcap, allow_failure=True)
                if actual == RUN_AS_HASH and "CAP_SETGID + CAP_SETUID present and effective" in capability:
                    return True
            except Exception as error:
                self.log(f"Restore check failed: {error}")
        return False

    def extract_range(self, source, offset, length, destination):
        with open(source, "rb") as input_stream, open(destination, "wb") as output_stream:
            input_stream.seek(offset)
            remaining = length
            while remaining:
                block = input_stream.read(min(1024 * 1024, remaining))
                if not block:
                    raise RuntimeError("Unexpected end of critical dump")
                output_stream.write(block)
                remaining -= len(block)

    def boot_state(self, path):
        info = inspect_boot(path)
        boot_hash = info["BOOT_SHA256"]
        if boot_hash == BOOT_STOCK_HASH and info["SU_PRESENT"] == "0":
            return "STOCK", info
        if info["SU_PRESENT"] == "1" and info["SU_SHA256"] == SU_HASH:
            if info["SBIN_MODE"] == "0755" and info["SU_MODE"] == "6755":
                return "ROOT", info
            if info["SBIN_MODE"] == "0750" and info["SU_MODE"] == "6755":
                return "ROOT_V1", info
        return "UNKNOWN", info

    def save_stock_backup(self, boot, recovery, run_as, platform_file, critical):
        target = self.backup_root / self.device
        target.mkdir(parents=True, exist_ok=True)
        files = {
            "boot-stock.img": boot,
            "recovery-stock.img": recovery,
            "run-as.stock": run_as,
            "platform.xml": platform_file,
            "critical-stock.bin": critical,
        }
        for name, source in files.items():
            destination = target / name
            if destination.exists() and sha256(destination) != sha256(source):
                raise RuntimeError(f"A conflicting local backup already exists: {destination}")
            if not destination.exists():
                shutil.copy2(source, destination)
        self.log(f"Device stock backup: {target}")

    def full_backup(self):
        self.banner("PS202 FULL DEVICE BACKUP")
        run_as = self.backup_basic()
        remote_dir = "/data/local/tmp/ps202-root-backup"
        remote_dcow = f"{remote_dir}/dcow"
        remote_dumper = f"{remote_dir}/dumper"
        remote_stock = f"{remote_dir}/run-as.stock"
        remote_getcap = f"{remote_dir}/getcap"
        visible_dump = "/storage/sdcard0/PS202-critical-current.bin"
        critical = self.run_dir / "PS202-critical-current.bin"
        boot = self.run_dir / "boot-current.img"
        recovery = self.run_dir / "recovery-current.img"
        platform_file = self.run_dir / "platform.xml"
        exploit_attempted = False
        rooted = False
        dump_created = False
        restored = False
        saved_error = None
        self.adb_shell(f"rm -f {visible_dump}", allow_failure=True)
        self.adb_shell(f"rm -rf {remote_dir}; mkdir {remote_dir}")
        self.push(self.payloads / "dcow-ps202-armv7", remote_dcow)
        self.push(self.payloads / "run-as-root-dumper-v7", remote_dumper)
        self.push(run_as, remote_stock)
        self.push(self.payloads / "getcap-run-as-armv7", remote_getcap)
        self.adb_shell(f"chmod 755 {remote_dcow} {remote_dumper} {remote_getcap}; chmod 644 {remote_stock}")
        try:
            _, space = self.adb_shell("df /storage/sdcard0", allow_failure=True)
            self.log(f"Primary storage space:\n{space}")
            for attempt in range(1, 6):
                self.log()
                self.log(f"Dirty COW dump attempt {attempt}/5")
                exploit_attempted = True
                self.adb_shell(f"{remote_dcow} {remote_dumper} /system/bin/run-as", allow_failure=True)
                time.sleep(0.75)
                _, root_test = self.adb_shell("/system/bin/run-as -c id", allow_failure=True)
                if "uid=0(root)" in root_test and "1023(media_rw)" in root_test:
                    rooted = True
                    break
            if not rooted:
                raise RuntimeError("Temporary root was not obtained for the backup")
            _, dump_text = self.adb_shell("/system/bin/run-as --dump", allow_failure=True)
            if "DUMP_OK 57933824" not in dump_text:
                raise RuntimeError("The eMMC dumper did not confirm the expected size")
            _, remote_size = self.adb_shell(f"ls -ln {visible_dump}", allow_failure=True)
            if " 57933824 " not in f" {remote_size} ":
                raise RuntimeError("The remote critical dump has an unexpected size")
            dump_created = True
        except Exception as error:
            saved_error = error
        finally:
            if exploit_attempted:
                restored = self.restore_run_as(remote_dcow, remote_stock, remote_getcap)
            else:
                restored = True
            if restored:
                self.adb_shell(f"rm -rf {remote_dir}", allow_failure=True)
        if not restored:
            raise RuntimeError("CRITICAL: run-as restoration could not be verified. Do not reboot or disconnect the console")
        if saved_error:
            raise saved_error
        if not dump_created:
            raise RuntimeError("The critical dump was not created")
        self.pull(visible_dump, critical)
        if critical.stat().st_size != CRITICAL_SIZE:
            raise RuntimeError("The downloaded critical dump has an unexpected size")
        self.extract_range(critical, BOOT_OFFSET, IMAGE_SIZE, boot)
        self.extract_range(critical, RECOVERY_OFFSET, IMAGE_SIZE, recovery)
        if boot.read_bytes()[:8] != b"ANDROID!" or recovery.read_bytes()[:8] != b"ANDROID!":
            raise RuntimeError("The extracted boot or recovery image is invalid")
        recovery_hash = sha256(recovery)
        state, info = self.boot_state(boot)
        self.log(f"Critical SHA256: {sha256(critical)}")
        self.log(f"Boot SHA256:     {info['BOOT_SHA256']}")
        self.log(f"Recovery SHA256: {recovery_hash}")
        self.log(f"Boot state:      {state}")
        if recovery_hash != RECOVERY_HASH:
            raise RuntimeError("Recovery does not match the tested PS202 firmware")
        if state == "UNKNOWN":
            raise RuntimeError("The boot ramdisk is not a supported stock or toolkit-rooted image")
        if state == "STOCK":
            self.save_stock_backup(boot, recovery, run_as, platform_file, critical)
        self.adb_shell(f"rm -f {visible_dump}", allow_failure=True)
        print(f"Backup saved to {self.run_dir}")
        return {"state": state, "boot": boot, "recovery": recovery, "run_as": run_as, "info": info}

    def prepare_writer(self, stock_image, patched_image, run_as):
        remote_dir = "/data/local/tmp/ps202-boot-flash"
        remote = {
            "dir": remote_dir,
            "dcow": f"{remote_dir}/dcow",
            "writer": f"{remote_dir}/writer",
            "stock_run_as": f"{remote_dir}/run-as.stock",
            "getcap": f"{remote_dir}/getcap",
            "stock_boot": f"{remote_dir}/boot-stock.img",
            "patched_boot": f"{remote_dir}/boot-patched.img",
        }
        self.adb_shell(f"rm -rf {remote_dir}; mkdir {remote_dir}")
        self.push(self.payloads / "dcow-ps202-armv7", remote["dcow"])
        self.push(self.payloads / "run-as-root-boot-writer", remote["writer"])
        self.push(run_as, remote["stock_run_as"])
        self.push(self.payloads / "getcap-run-as-armv7", remote["getcap"])
        self.push(stock_image, remote["stock_boot"])
        self.push(patched_image, remote["patched_boot"])
        self.adb_shell(f"chmod 755 {remote['dcow']} {remote['writer']} {remote['getcap']}; chmod 644 {remote['stock_run_as']} {remote['stock_boot']} {remote['patched_boot']}")
        return remote

    def activate_writer(self, remote):
        for attempt in range(1, 6):
            self.log()
            self.log(f"Dirty COW boot writer attempt {attempt}/5")
            self.adb_shell(f"{remote['dcow']} {remote['writer']} /system/bin/run-as", allow_failure=True)
            time.sleep(0.75)
            _, probe = self.adb_shell("/system/bin/run-as --check", allow_failure=True)
            if any(value in probe for value in ("STATE_STOCK", "STATE_PATCHED", "STATE_UNKNOWN")):
                return True
        return False

    def writer_state(self):
        _, text = self.adb_shell("/system/bin/run-as --check", allow_failure=True)
        for state in ("STOCK", "PATCHED", "UNKNOWN"):
            if f"STATE_{state}" in text:
                return state
        raise RuntimeError("The boot writer returned an unknown state")

    def confirm(self, prompt, word):
        if self.args.yes:
            print(f"{prompt} [confirmed by --yes]")
            return
        answer = input(f"{prompt}\nType {word}: ").strip()
        if answer != word:
            raise RuntimeError("Confirmation was not received")

    def reboot_wait(self):
        print("Rebooting the PS202...")
        self.adb_raw(["-s", self.device, "reboot"])
        offline_deadline = time.time() + 30
        while time.time() < offline_deadline:
            code, text = self.adb_raw(["-s", self.device, "get-state"], allow_failure=True, quiet=True)
            if code != 0 or text.strip() != "device":
                break
            time.sleep(0.5)
        online_deadline = time.time() + 180
        while time.time() < online_deadline:
            code, text = self.adb_raw(["-s", self.device, "get-state"], allow_failure=True, quiet=True)
            if code == 0 and text.strip() == "device":
                break
            time.sleep(2)
        else:
            raise RuntimeError("The PS202 did not return through ADB after reboot")
        boot_deadline = time.time() + 120
        while time.time() < boot_deadline:
            if self.prop("sys.boot_completed") == "1":
                time.sleep(5)
                return
            time.sleep(2)
        raise RuntimeError("Android did not complete booting")

    def verify_root(self):
        self.banner("PS202 PERSISTENT ROOT VERIFICATION")
        _, permissions = self.adb_shell("ls -ld /sbin; ls -l /sbin/su", allow_failure=True)
        _, absolute = self.adb_shell("/sbin/su -c id", allow_failure=True)
        _, path_root = self.adb_shell("su -c id", allow_failure=True)
        run_as = self.run_dir / "run-as.verify"
        self.pull("/system/bin/run-as", run_as)
        if "drwxr-xr-x" not in permissions:
            raise RuntimeError("/sbin is not mode 0755")
        if "-rwsr-sr-x" not in permissions:
            raise RuntimeError("/sbin/su is not mode 6755")
        if "uid=0(root)" not in absolute or "uid=0(root)" not in path_root:
            raise RuntimeError("Persistent root did not return uid=0(root)")
        if sha256(run_as) != RUN_AS_HASH:
            raise RuntimeError("run-as is not stock")
        print("PERSISTENT ROOT VERIFIED")
        print("/sbin:    0755")
        print("/sbin/su: root:root 6755")
        print("run-as:   stock")

    def install(self, backup):
        self.banner("PS202 PERSISTENT ROOT INSTALLATION")
        if backup["state"] == "ROOT":
            print("A compatible rooted boot image is already installed")
            self.verify_root()
            return
        if backup["state"] not in ("STOCK", "ROOT_V1"):
            raise RuntimeError(f"Unsupported boot state: {backup['state']}")
        generated = self.run_dir / "boot-root-generated.img"
        info = patch_boot(backup["boot"], self.payloads / "su-armv7", generated)
        self.log(f"Generated root boot SHA256: {info['BOOT_SHA256']}")
        remote = self.prepare_writer(backup["boot"], generated, backup["run_as"])
        attempted = False
        restored = False
        flashed = False
        saved_error = None
        try:
            attempted = True
            if not self.activate_writer(remote):
                raise RuntimeError("The temporary boot writer was not obtained")
            if self.writer_state() != "STOCK":
                raise RuntimeError("The current boot does not match the device image that was just dumped")
            self.confirm("The device boot is backed up and verified. Exactly 6 MiB will be written to the boot partition", "ROOT")
            _, flash_text = self.adb_shell("/system/bin/run-as --flash", allow_failure=True)
            if "FLASH_OK" not in flash_text or self.writer_state() != "PATCHED":
                raise RuntimeError("The generated root boot was not verified after flashing")
            flashed = True
        except Exception as error:
            saved_error = error
        finally:
            if attempted:
                restored = self.restore_run_as(remote["dcow"], remote["stock_run_as"], remote["getcap"])
            else:
                restored = True
        if not restored:
            raise RuntimeError("CRITICAL: run-as restoration could not be verified. Do not reboot or disconnect the console")
        if saved_error:
            raise saved_error
        if not flashed:
            raise RuntimeError("The generated boot image was not flashed")
        self.confirm("The generated root boot is installed and run-as is stock. The console will reboot", "REBOOT")
        self.reboot_wait()
        self.verify_root()
        self.adb_shell(f"rm -rf {remote['dir']}", allow_failure=True)

    def find_stock_backup(self):
        target = self.backup_root / self.device / "boot-stock.img"
        if not target.is_file():
            raise RuntimeError("No local stock boot backup exists for this device. Restore is intentionally blocked")
        if target.stat().st_size != IMAGE_SIZE or sha256(target) != BOOT_STOCK_HASH:
            raise RuntimeError("The local stock boot backup failed its integrity check")
        return target

    def restore(self, backup):
        self.banner("PS202 STOCK BOOT RESTORATION")
        if backup["state"] == "STOCK":
            print("Boot is already stock")
            return
        if backup["state"] not in ("ROOT", "ROOT_V1"):
            raise RuntimeError("The current boot is not recognized as a toolkit-rooted image")
        stock_boot = self.find_stock_backup()
        self.confirm("Persistent root will be removed using this device's own saved stock boot", "STOCK")
        remote = self.prepare_writer(stock_boot, backup["boot"], backup["run_as"])
        attempted = False
        restored_run_as = False
        restored_boot = False
        saved_error = None
        try:
            attempted = True
            if not self.activate_writer(remote):
                raise RuntimeError("The temporary boot writer was not obtained")
            if self.writer_state() != "PATCHED":
                raise RuntimeError("The current rooted boot does not match the image dumped from this device")
            _, restore_text = self.adb_shell("/system/bin/run-as --restore", allow_failure=True)
            if "RESTORE_OK" not in restore_text or self.writer_state() != "STOCK":
                raise RuntimeError("The stock boot was not verified after restoration")
            restored_boot = True
        except Exception as error:
            saved_error = error
        finally:
            if attempted:
                restored_run_as = self.restore_run_as(remote["dcow"], remote["stock_run_as"], remote["getcap"])
            else:
                restored_run_as = True
        if not restored_run_as:
            raise RuntimeError("CRITICAL: run-as restoration could not be verified. Do not reboot or disconnect the console")
        if saved_error:
            raise saved_error
        if not restored_boot:
            raise RuntimeError("Stock boot was not restored")
        self.confirm("Stock boot is restored and run-as is stock. The console will reboot", "REBOOT")
        self.reboot_wait()
        _, root_text = self.adb_shell("su -c id", allow_failure=True)
        run_as = self.run_dir / "run-as.after-restore"
        self.pull("/system/bin/run-as", run_as)
        if "uid=0(root)" in root_text:
            raise RuntimeError("Root is still active after stock restoration")
        if sha256(run_as) != RUN_AS_HASH:
            raise RuntimeError("run-as is not stock after restoration")
        self.adb_shell(f"rm -rf {remote['dir']}", allow_failure=True)
        print("STOCK BOOT RESTORED AND ROOT REMOVED")

    def status(self):
        self.banner("PS202 STATUS")
        run_as = self.run_dir / "run-as.status"
        self.pull("/system/bin/run-as", run_as)
        _, root_text = self.adb_shell("su -c id", allow_failure=True)
        _, sbin = self.adb_shell("ls -ld /sbin; ls -l /sbin/su", allow_failure=True)
        print(f"Device: {self.device}")
        print(f"run-as SHA256: {sha256(run_as)}")
        print("run-as: STOCK" if sha256(run_as) == RUN_AS_HASH else "run-as: NOT STOCK")
        print("Persistent root: ACTIVE" if "uid=0(root)" in root_text else "Persistent root: NOT DETECTED")
        if sbin:
            print(sbin)

    def execute(self):
        self.banner("PS202 ROOT TOOLKIT")
        self.verify_assets()
        self.resolve_adb()
        print(f"ADB: {self.adb}")
        self.select_device()
        self.initialize_output()
        self.verify_device()
        if self.action == "status":
            self.status()
        elif self.action == "verify":
            self.verify_root()
        elif self.action == "backup":
            self.full_backup()
        elif self.action == "install":
            self.install(self.full_backup())
        elif self.action == "restore":
            self.restore(self.full_backup())
        else:
            raise RuntimeError(f"Unknown action: {self.action}")
        self.banner("OPERATION COMPLETED")
        print(f"Output and log: {self.run_dir}")


def choose_action():
    print()
    print("PS202 Root Toolkit")
    print("1. Install persistent root")
    print("2. Verify persistent root")
    print("3. Create a full device backup")
    print("4. Restore stock boot and remove root")
    print("5. Show device status")
    print("Q. Quit")
    choice = input("Select an option: ").strip().lower()
    mapping = {"1": "install", "2": "verify", "3": "backup", "4": "restore", "5": "status"}
    if choice == "q":
        return None
    if choice not in mapping:
        raise RuntimeError("Invalid menu selection")
    return mapping[choice]


def main():
    parser = argparse.ArgumentParser(prog="PS202 Root Toolkit")
    parser.add_argument("action", nargs="?", choices=("install", "verify", "backup", "restore", "status"))
    parser.add_argument("--serial")
    parser.add_argument("--yes", action="store_true")
    parser.add_argument("--output")
    parser.add_argument("--inspect-boot")
    parser.add_argument("--patch-boot", nargs=3, metavar=("INPUT", "SU", "OUTPUT"))
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    if args.inspect_boot:
        for key, value in inspect_boot(args.inspect_boot).items():
            print(f"{key}={value}")
        return 0
    if args.patch_boot:
        for key, value in patch_boot(*args.patch_boot).items():
            print(f"{key}={value}")
        return 0
    if args.self_test:
        root = Path(__file__).resolve().parent.parent
        for name, expected in PAYLOAD_HASHES.items():
            if sha256(root / "payloads" / name) != expected:
                raise RuntimeError(f"Payload self-test failed: {name}")
        print("SELF_TEST_OK")
        return 0
    if not args.action:
        args.action = choose_action()
        if not args.action:
            return 0
    try:
        Toolkit(args).execute()
        return 0
    except KeyboardInterrupt:
        print("\nOperation cancelled")
        return 130
    except Exception as error:
        print()
        print("=" * 48)
        print("OPERATION STOPPED")
        print("=" * 48)
        print(str(error))
        return 1


if __name__ == "__main__":
    sys.exit(main())
