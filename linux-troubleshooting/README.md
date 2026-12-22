# Linux Troubleshooting Notes

Real problems from my own laptop (Linux Mint, Ubuntu 24.04 base, Python 3.12),
written up as symptom, diagnosis, fix and lesson. Addresses and hostnames are
placeholders. Where I never confirmed a cause, the notes say so.

| # | Problem | Area | Status |
|---|---------|------|--------|
| 1 | [Kernel updates stuck half-configured](#1-kernel-updates-stuck-half-configured) | dpkg, DKMS, boot | Fixed |
| 2 | [Corrupted kernel module](#2-corrupted-kernel-module) | Integrity, disk health | Fixed, cause unknown |
| 3 | [WireGuard handshake works, no traffic returns](#3-wireguard-handshake-works-no-traffic-returns) | Networking, VPN | Narrowed to the server side, not confirmed |
| 4 | [pip segfaults while installing a package](#4-pip-segfaults-while-installing-a-package) | Python packaging | Fixed, cause unknown |
| 5 | [Virtual environment without its packages](#5-virtual-environment-without-its-packages) | Python tooling | Fixed |

## 1. Kernel updates stuck half-configured

**Symptom:** installing an unrelated package (`cmake`) made apt retry about a
dozen kernel packages, and they all failed. The newest kernels had no initrd in
`/boot`, so booting one of them would probably have failed.

**Diagnosis**

```bash
uname -r                      # the kernel that is running now
sudo dpkg --audit             # packages left half-configured
ls -l /boot/initrd.img-* /boot/vmlinuz-*   # kernels without a matching initrd
df -h / /boot                 # rule out a full disk
```

The distribution's `virtualbox-dkms` 7.0.16 did not build against the new 7.0
kernels. Each kernel's post-install hook runs DKMS, so one broken module blocked
every kernel package. One retry also hung for about 20 minutes on that build.

**Fix**

I stopped the hung build with Ctrl+C, then:

```bash
# dpkg -r works even while other packages are half-configured
sudo dpkg -r virtualbox-qt virtualbox virtualbox-dkms

# finish the interrupted kernel setup
sudo dpkg --configure -a

# verify before rebooting
sudo dpkg --audit             # should print nothing
ls -l /boot/initrd.img-*      # every kernel should have one
```

The laptop then rebooted cleanly.

**Lesson:** don't reboot while kernel packages are half-configured. Check that
each kernel has an initrd first, and know which older kernel you can pick under
"Advanced options" in the boot menu.

## 2. Corrupted kernel module

**Symptom:** a `Data corruption detected` message during the kernel setup above.

**Diagnosis**

```bash
# test every compressed module of one kernel version
find /lib/modules/<kernel-version> -name '*.ko.zst' -exec zstd -tq {} +

# look for storage errors, then check the drive's own health data
sudo dmesg | grep -iE 'i/o error|ext4-fs error|nvme.*error'
sudo apt install smartmontools
sudo smartctl -H -A /dev/nvme0n1
```

One file was damaged: `i40e.ko.zst`, a server network card driver that this
laptop doesn't use. SMART passed with 0 media errors and 0% wear.

**Fix:** after booting a newer kernel, I removed the damaged one.

```bash
sudo apt purge linux-image-<old-version> linux-modules-<old-version>
```

**Cause:** not confirmed. The disk looks healthy, so the remaining suspects are
faulty RAM (test with `memtest86+`) and an unclean shutdown. The drive had
recorded 21 of those.

**Lesson:** a SMART pass doesn't explain corruption. It only makes the disk a
less likely cause.

## 3. WireGuard handshake works, no traffic returns

**Symptom:** a lab VPN showed a recent handshake, but internal hostnames didn't
resolve and connections to internal IPs timed out.

**Diagnosis**, one layer at a time:

```bash
sudo wg show                          # is there a recent handshake?
nslookup host.lab.example 192.0.2.2   # does the VPN's DNS server answer?
nc -v 192.0.2.3 31337                 # refused, timed out or open?
ip route get 192.0.2.3                # does traffic leave through wg0?
sudo grep Address /etc/wireguard/wg0.conf   # does it match the interface?
```

Then I watched the counters in one terminal while pinging from another:

```bash
watch -n1 'sudo wg show wg0 transfer'
ping -c5 192.0.2.2
```

| Check | Result |
|-------|--------|
| Handshake | Recent |
| Route | Correct, via `wg0` |
| Interface address | Same as in the config file |
| DNS over the VPN | Timed out |
| Ping | 100% packet loss |
| Counters | Sent increased, received stayed flat |

**Conclusion:** packets entered the tunnel and nothing came back. That points to
the server side, such as a key without network access or an address that doesn't
match the one assigned to the key. I haven't confirmed which.

**Lesson:** a handshake only proves that the keys match. It says nothing about
routing or access behind the server. A hosts-file entry fixes name resolution,
but it can't help when the IP itself is unreachable.

## 4. pip segfaults while installing a package

**Symptom:** `pip install` ended with `Segmentation fault (core dumped)` while
installing a 97 MB wheel, and the command it should have added was missing.

**Diagnosis**

```bash
df -h ~                  # disk space: fine
free -h                  # free memory: fine
sudo dmesg | tail -5     # general protection fault inside python3.12
```

**Fix:** use a different installer, and force it to replace the leftovers.

```bash
pip install uv
uv pip install --reinstall <package> <other-packages-from-the-crashed-run>
```

A plain `uv pip install` did nothing, because the crashed run had left enough
behind for the package to look installed.

**Cause:** not confirmed. Free memory was fine, but that doesn't rule out faulty
RAM, which is also a suspect in case 2.

**Lesson:** after a crashed install, "already satisfied" can't be trusted.

## 5. Virtual environment without its packages

**Symptom:** `ModuleNotFoundError: No module named 'pwn'` from an environment
that was supposed to contain pwntools.

**Diagnosis**

```bash
ls ~/pwnenv/lib/python3.12/site-packages     # is anything installed?
~/pwnenv/bin/python -c "import pwn"          # test that exact interpreter
```

**Fix**

```bash
python3 -m venv ~/pwnenv                     # restores pip, deletes nothing
~/pwnenv/bin/pip install pwntools
~/pwnenv/bin/python -c "import pwn; print('pwntools works')"
```

**Lesson:** calling `<venv>/bin/python` and `<venv>/bin/pip` directly removes any
doubt about which environment is in use.
