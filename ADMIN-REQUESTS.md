# What the administrator needs to grant — one sitting

Machine: **HP EliteBook x360 830 G7**, Windows 11 Pro build 26200
Account: `TMCLTD\hamza.tahir` (currently **not** a local administrator)
Purpose: run two MySQL instances in Docker so a development project can hold an
AES-256 key as two shares in two independent databases.

Everything below is local to this laptop. Nothing listens on the network, nothing
is exposed outside `localhost`, and no inbound firewall rule is requested.

---

## Read this first — the good news

The Windows side is **already in place**. These were checked, not assumed:

| Check | Value | Meaning |
|---|---|---|
| `VirtualMachinePlatform` | `InstallState=1` | already enabled |
| `Microsoft-Windows-Subsystem-Linux` | `InstallState=1` | already enabled |
| `HypervisorPresent` | `True` | a hypervisor is running |
| VBS / Device Guard status | `2` (running) | HVCI is on, and it needs VT-x to run |
| `hypervisorlaunchtype` | not set (Auto) | not disabled by policy |
| `wsl --list --online` | works | WSL plumbing is functional |
| Windows build | 26200 | well above WSL2's 19041 minimum |
| Free space | C: 68 GB, D: 232 GB | ample |

**A BIOS change is probably not needed.** `Get-CimInstance Win32_Processor` reports
`VirtualizationFirmwareEnabled = False`, which looks alarming and is misleading:
when a hypervisor is running, the root partition no longer sees the VT-x extensions
directly and always reports `False`. Since Virtualization-Based Security is
*running*, VT-x is by definition enabled in firmware.

So please try Step 1 before touching the BIOS. Step 4 is the fallback if it fails.

---

## Step 1 — finish the WSL2 install (elevated PowerShell, ~5 min)

```powershell
wsl --install --no-distribution
wsl --set-default-version 2
wsl --install Ubuntu-24.04
```

A reboot may be requested after the first line. `wsl --status` currently reports
"WSL2 is unable to start since virtualisation is not enabled", but the optional
components it names are already enabled — that message is commonly emitted when
the WSL kernel/VM component has never been provisioned, which is what the first
line does.

**Verify:**

```powershell
wsl --status          # expect: Default Version: 2, with no error
wsl -l -v             # expect Ubuntu-24.04 listed, VERSION 2
```

If this succeeds, **skip Step 4 entirely.**

---

## Step 2 — install Docker Desktop, or a free alternative

### Licence warning — decide this before installing

Per Docker's subscription terms, **Docker Desktop requires a paid per-user
subscription for commercial use** in organisations above either threshold:

- more than **250 employees**, or
- more than **$10M** annual revenue

If TMCLTD is above either, Docker Desktop is a licensing decision, not just an
install. Please confirm before proceeding.

### Two free options that avoid the licence question entirely

Both give the same `docker` and `docker compose` commands this project needs.

**Option A — Docker Engine inside WSL2 (fully free, no Docker Desktop):**

```powershell
wsl -d Ubuntu-24.04 -u root -- bash -c "apt-get update && apt-get install -y docker.io docker-compose-v2 && usermod -aG docker \$SUDO_USER"
```

Then the project's compose file runs inside WSL. This is the lightest option: no
Windows service, no licence, no `docker-users` group, no EDR exclusions.

**Option B — Rancher Desktop or Podman Desktop** (both free, both provide a
Docker-compatible CLI).

### If Docker Desktop is approved

1. Install `Docker Desktop Installer.exe` (needs admin).
2. **Add the user to the local `docker-users` group** — without this the user
   cannot talk to the daemon and Docker appears broken:

```powershell
Add-LocalGroupMember -Group "docker-users" -Member "TMCLTD\hamza.tahir"
```

The user must sign out and back in for the group to take effect.

3. Set Docker Desktop to use the **WSL2 backend** (Settings → General).

---

## Step 3 — network and endpoint-protection allowances

| Needed | Why | Notes |
|---|---|---|
| Outbound HTTPS to `registry-1.docker.io` and `auth.docker.io` | to pull the `mysql:8.4` image, once | ~600 MB total |
| Corporate proxy / TLS-inspection exception for the above | image pulls fail with x509 errors behind TLS inspection | the usual cause of "docker pull hangs" |
| EDR / antivirus exclusion for the WSL virtual disks | real-time scanning of a live `.vhdx` cripples container disk I/O | `%LOCALAPPDATA%\Docker\wsl\**\*.vhdx` and `%LOCALAPPDATA%\wsl\**\*.vhdx` — **Docker Desktop only**, not needed for Option A |
| Local TCP ports **3308** and **3309** free | the two MySQL containers | `localhost` only — **no inbound firewall rule requested** |

Nothing here requires an inbound rule, a domain change, or a certificate.

---

## Step 4 — only if Step 1 failed with a virtualisation error

HP EliteBook x360 830 G7: reboot → **F10** → *Advanced* → *System Options* →
enable **Virtualization Technology (VTx)** → F10 to save.

Two things to know before doing this:

- The option may be **greyed out** and locked behind a BIOS setup password set by
  IT. If so, this needs the BIOS password, not just Windows admin.
- Please do **not** disable Memory Integrity / HVCI to make Docker work. It is
  running now and WSL2 coexists with it. Turning it off is a real reduction in
  the machine's security posture and should not be a side effect of installing a
  development tool.

---

## The cheaper alternative, if Docker is refused

The project does not actually need containers — it needs **two independent MySQL
servers**. That can be done with a second native MySQL instance: no
virtualisation, no WSL, no Docker, no licence, no reboot.

One elevated command, using the MySQL 8.4 already installed at
`C:\Users\hamza.tahir\AppData\Local\Programs\MySQL\mysql-8.4.9-winx64`:

```powershell
# creates a second service listening on 3308 with its own data directory
& "C:\Users\hamza.tahir\AppData\Local\Programs\MySQL\mysql-8.4.9-winx64\bin\mysqld.exe" `
    --install MySQL80B --defaults-file="D:\mysql-b\my.ini"
Start-Service MySQL80B
```

(The `my.ini` and data directory are prepared by the project beforehand; only the
`--install` and `Start-Service` lines need administrator rights.)

This delivers the property that actually matters — two separate servers, two
separate administrators, and neither one's administrator able to read the other's
key share. Containers only add packaging on top of that.

---

## Summary of what is being asked for

| # | Request | Rights needed | Reboot |
|---|---|---|---|
| 1 | `wsl --install --no-distribution` + a distro | local admin | possibly |
| 2 | Docker Desktop **or** Docker Engine in WSL2 | local admin | no |
| 3 | Add user to `docker-users` (Docker Desktop only) | local admin | sign out |
| 4 | Proxy exception + EDR exclusion for `.vhdx` | endpoint admin | no |
| 5 | BIOS VTx — **only if step 1 fails** | BIOS password | yes |
| — | *Alternative:* second MySQL service on port 3308 | local admin | no |

Least-privilege path if the admin wants to grant as little as possible:
**Step 1 + Option A (Docker Engine in WSL2)**. That is two elevated commands, no
licence, no group membership, no EDR change.
