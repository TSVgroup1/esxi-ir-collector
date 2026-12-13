# ESXi incident response collector

A free, read-only shell script that collects the evidence an investigator needs from a VMware ESXi host after a ransomware or intrusion event, in one archive.

Built by the [TSV Group](https://tsvgroup.co) incident response team from real ESXi ransomware cases.

| | |
|---|---|
| Script | `esxi_collect.sh` |
| Version | 1.0 (2026-12-08) |
| SHA-256 | `20d59d3443da2fe00310752b16a018b38a309bbe5c485508c17e06558c1d2b3f` |
| Runs on | ESXi 6.x, 7.x and 8.x, as root (SSH or ESXi Shell) |

## What it collects

- **Host identity and state:** version, uptime, UUID, VM inventory, process list, network connections, ARP and routes.
- **Accounts and access:** local accounts, permissions, the `esxAdminsGroup` setting, shell timeouts and warnings, SSH `authorized_keys`.
- **Hardening and persistence:** installed VIBs and their acceptance level, `execInstalledOnly`, firewall rules and allowed IPs, cron, `/etc/rc.local.d`, motd and welcome text.
- **Logs:** auth, shell, hostd, vpxa, vmkernel and syslog, from wherever the host really keeps them (the persistent scratch location is resolved, not assumed).
- **Datastores:** VM folder listings, ransom notes and encrypted-file markers, recently written executables with hashes, and invalid VM reasons.

## Safety

- Read-only. It never powers off, deletes, reconfigures or modifies a VM, VMDK or setting.
- It only creates its own output folder and one `.tgz` archive.
- It asks before writing anything. Nothing is sent anywhere.

## How to run

1. Copy `esxi_collect.sh` to the host and check the hash:
   ```sh
   sha256sum esxi_collect.sh
   ```
2. Run it as root:
   ```sh
   sh ./esxi_collect.sh                                     # output in /tmp
   sh ./esxi_collect.sh /vmfs/volumes/<datastore-with-space>   # if /tmp is small
   ```
3. Check the `[CHECK]` lines at the end. The auth, shell and hostd logs must be larger than 0 bytes. If they are empty, the host logs somewhere else (often a datastore scratch folder) and the script tells you where it looked.
4. Run it on every ESXi host, not only the one that was encrypted.

## Notes

- On many hosts `/var/log` is a small ramdisk and the real history sits on a datastore scratch folder. Collect it before a reboot wipes the ramdisk.
- Do not reboot or reinstall a host before collecting: the in-memory logs and the process list are lost.

## Need help?

If the output shows signs of compromise, or you want a second pair of eyes on it, the [TSV Group](https://tsvgroup.co) incident response team can help: [tsvgroup.co](https://tsvgroup.co).

## License

MIT. See [LICENSE](LICENSE). Provided as is, without warranty. Test it on a non-production system first where you can, and follow your own change process.
