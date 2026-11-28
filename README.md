# DJI O4 Lite (za530) Root Shell

Command injection in `dji_blackbox` on the DJI O4 Lite air unit (codename za530).
Same vulnerability as on the DJI Goggles N3 (zv300), just a different DUML destination byte.

## Vulnerability

`bb_event_cb_log_export_ext` handler builds:
```c
snprintf(buf, 0x200, "busybox df | grep %s", attacker_string);
system(buf);
```
No sanitization. Inject via `;` in the path string to get root (uid 0, SELinux domain `u:r:dji_services:s0`).

## Wire format (DUML v1)

```
dst=0x1D  cmd_set=0x19  cmd_id=0x31
payload: 01 02 00 <len> <shell_string> 00
```

- `0x1D` is the O4 Lite target (goggles use `0x5D`)
- Byte 0 = 0x01 (start), byte 1 = 0x02 (protocol v2), byte 3 = string length
- String must be NUL-terminated, exporter must be idle (else returns `0xd7`)

### DUML frame layout

```
byte 0:       SOF = 0x55
byte 1-2:     length (10-bit LE, upper bits = version)
byte 3:       CRC-8 header check (poly=0x31, init=0xEE, reflected)
byte 4:       SRC (sender id, e.g. 0x0A)
byte 5:       DST (0x1D for za530)
byte 6-7:     seq (16-bit LE)
byte 8:       flags (0x40 = request-needs-ack)
byte 9:       cmd_set
byte 10:      cmd_id
byte 11..N-3: payload
byte N-2..N-1: CRC-16 (DJI OSDK wCRC_Table, init=0x3692, over entire frame)
```

### Response codes

| byte | meaning |
|------|---------|
| `0x00` | command ran, exit status 0 |
| `0xe0` | no handler at (cmd_set, cmd_id) |
| `0xe8` | shell ran but `df\|grep` found nothing |
| `0xd7` | exporter busy, retry later |

## Tested firmware versions

| Firmware | Root | ADB | antirollback | selinux permissive |
|----------|------|-----|--------------|--------------------|
| v01.00.0100 | yes | yes | no  | n/a |
| v01.00.0200 | yes | yes | no  | n/a |
| v01.00.0300 | yes | yes | no  | **yes** |
| **v01.00.0400** | **yes** | **yes** | **yes (1)** | **yes** |

> **v01.00.0200**: USB autosuspend causes instability on Linux, the script disables it automatically.
>
> **v01.00.0400** sets `antirollback:1`. Once installed, the device will refuse to flash any older firmware version.
>
> **selinux permissive**: `./selinux_permissive.sh flip` writes one byte in `/dev/mem` to switch the kernel to permissive at runtime. Not persistent across reboot. Phys addr `0x011c5998` is stable for the shared 5.4.123-rt59 kernel used by V0300/V0400; the other firmwares were not tested.

## Usage

Requires Linux, Python 3, pyusb, adb. Device connected via USB.

Root and enable ADB automatically:
```bash
sudo python3 root_and_adb.py
```

Or spawn the root shell manually:
```bash
sudo python3 spawn_o4.py              # spawn persistent nc listener on :4444
sudo python3 spawn_o4.py --cmd "id"   # run a single command
sudo python3 spawn_o4.py --stop       # kill the listener
```

Then connect:
```bash
nc 192.168.42.2 4444
```

### Enable ADB

Over the root shell:
```bash
setprop service.adb.root 1
setprop service.adb.tcp.port 5555
setprop sys.usb.config none
sleep 3
setprop sys.usb.config rndis,mass_storage,bulk,acm,adb
```

## Notes

- USB interface 4 (vendor bulk), endpoints 0x04 (OUT) / 0x85 (IN)
- Same cmd_set/cmd_id as goggles, only dst differs (0x1D vs 0x5D)
- Confirmed by brute-forcing all 256 cmd_ids under cmd_set=0x19 on dst=0x1D, only 0x31 responds
- `adbd` ships on the device but starts under wrong SELinux label (`u:r:su:s0`), falls back to loopback:5037. The `sys.usb.config` trick above fixes this.
