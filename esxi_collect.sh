#!/bin/sh
# =============================================================================
# ESXi host evidence collector (read-only)            Incident Response Team
#
# Run as root on EACH ESXi host (SSH or ESXi Shell):
#     sh ./esxi_collect.sh              # output in /tmp (default)
#     sh ./esxi_collect.sh /vmfs/volumes/<datastore-with-free-space>
# Use the second form if /tmp reports low free space.
#
# What it does: reads configuration, logs, shell history and a listing of the
# datastores, and packs them into ONE .tgz. It never powers off, deletes,
# reconfigures or modifies any VM, VMDK or setting. It only creates its own
# output folder and archive.
# At the end, check the [CHECK] lines (auth/shell/hostd logs must be > 0 bytes)
# and send the single .tgz to your incident response team.
# =============================================================================

main() {
set -u
umask 077
OUTBASE="${1:-/tmp}"
HOST=$(hostname -s 2>/dev/null || hostname)
NOWZ=$(date -u +%Y%m%dT%H%M%SZ)
OUT="$OUTBASE/ir_${HOST}_${NOWZ}"

echo "[*] Host=$HOST  UTC=$NOWZ"
echo "[*] Output folder will be: $OUT"
df -h "$OUTBASE" 2>/dev/null | tail -1
printf "Continue? (y/N) "; read ANS
[ "$ANS" = "y" ] || [ "$ANS" = "Y" ] || { echo "Aborted, nothing written."; return 1; }
mkdir -p "$OUT/cmd" "$OUT/logs" "$OUT/etc" "$OUT/datastore" "$OUT/vmlogs" || return 1

# --- 0. Resolve scratch (real log files live in $SCRATCH/log, /var/log is symlinks)
SCRATCH=$(esxcli system settings advanced list -o /ScratchConfig/CurrentScratchLocation 2>/dev/null \
          | sed -n 's/^[[:space:]]*String Value:[[:space:]]*//p' | head -1)
[ -z "$SCRATCH" ] && SCRATCH=$(readlink /scratch 2>/dev/null)
[ -z "$SCRATCH" ] && SCRATCH="/scratch"
LOGDIR="$SCRATCH/log"; [ -d "$LOGDIR" ] || LOGDIR="/var/log"
echo "scratch=$SCRATCH logdir=$LOGDIR" > "$OUT/cmd/_scratch_location.txt"
ls -la "$LOGDIR" > "$OUT/cmd/_logdir_listing.txt" 2>&1

# --- 1. Host / config snapshot
echo "[*] Host configuration ..."
date -u                                        > "$OUT/cmd/collection_time_utc.txt" 2>&1
esxcli system version get                      > "$OUT/cmd/version.txt" 2>&1
esxcli system uuid get                         > "$OUT/cmd/uuid.txt" 2>&1
uptime                                         > "$OUT/cmd/uptime.txt" 2>&1
hostname -f                                    > "$OUT/cmd/hostname.txt" 2>&1
esxcli network ip interface ipv4 get           > "$OUT/cmd/ipconfig.txt" 2>&1
esxcli network ip connection list              > "$OUT/cmd/netconnections.txt" 2>&1
esxcli network ip neighbor list                > "$OUT/cmd/arp.txt" 2>&1
esxcli network ip route ipv4 list              > "$OUT/cmd/routes.txt" 2>&1
esxcli network firewall get                    > "$OUT/cmd/firewall.txt" 2>&1
esxcli network firewall ruleset list           > "$OUT/cmd/firewall_rules.txt" 2>&1
esxcli network firewall ruleset allowedip list > "$OUT/cmd/firewall_allowedip.txt" 2>&1
esxcli system account list                     > "$OUT/cmd/accounts.txt" 2>&1
esxcli system permission list                  > "$OUT/cmd/permissions.txt" 2>&1
esxcli software vib list                       > "$OUT/cmd/vibs.txt" 2>&1
esxcli software acceptance get                 > "$OUT/cmd/vib_acceptance.txt" 2>&1
esxcli system syslog config get                > "$OUT/cmd/syslog_config.txt" 2>&1
esxcli storage filesystem list                 > "$OUT/cmd/datastores.txt" 2>&1
esxcli system process list                     > "$OUT/cmd/process_list.txt" 2>&1
ps -c                                          > "$OUT/cmd/ps.txt" 2>&1
esxcli system settings kernel list -o execInstalledOnly > "$OUT/cmd/execInstalledOnly.txt" 2>&1
esxcli system settings advanced list -o /UserVars/SuppressShellWarning > "$OUT/cmd/shell_warning.txt" 2>&1
esxcli system settings advanced list -o /UserVars/ESXiShellTimeOut     > "$OUT/cmd/shell_timeout.txt" 2>&1
esxcli system settings advanced list -o /Config/HostAgent/plugins/hostsvc/esxAdminsGroup > "$OUT/cmd/esxAdminsGroup.txt" 2>&1
vim-cmd hostsvc/hostsummary 2>/dev/null | head -80 > "$OUT/cmd/host_summary.txt" 2>&1
vim-cmd vmsvc/getallvms                         > "$OUT/cmd/vm_inventory.txt" 2>&1
vim-cmd vimsvc/auth/permissions                 > "$OUT/cmd/vim_permissions.txt" 2>&1

# --- 2. Persistence / tamper surface
echo "[*] Accounts, keys, histories, startup scripts ..."
cp -pf /etc/ssh/sshd_config "$OUT/etc/sshd_config.txt" 2>/dev/null
for K in /etc/ssh/keys-*/authorized_keys; do
  [ -f "$K" ] && { echo "== $K =="; cat "$K"; echo; } >> "$OUT/etc/authorized_keys_ALL.txt" 2>/dev/null
done
for H in /.ash_history /root/.ash_history; do
  [ -f "$H" ] && { echo "===== $H ====="; cat "$H"; echo; } >> "$OUT/etc/shell_histories.txt" 2>/dev/null
done
find / /vmfs/volumes /tmp -maxdepth 3 -name '.ash_history' 2>/dev/null | \
  while read AH; do echo "===== $AH ====="; cat "$AH"; echo; done >> "$OUT/etc/shell_histories.txt" 2>/dev/null
cat /var/spool/cron/crontabs/root > "$OUT/etc/cron_root.txt" 2>&1
ls -la /var/spool/cron/crontabs/  > "$OUT/etc/cron_dir.txt" 2>&1
for M in /etc/rc.local.d/*.sh /etc/motd /etc/vmware/welcome; do
  [ -f "$M" ] && { echo "===== $M ====="; cat "$M"; echo; } >> "$OUT/etc/startup_scripts.txt" 2>/dev/null
done
ls -la /etc/rc.local.d/ > "$OUT/etc/rc_local_dir.txt" 2>&1
for F in /etc/vmware/hostd/vmInventory.xml /etc/vmware/hostd/authorization.xml /etc/vmware/hostd/pools.xml /etc/passwd /etc/shadow /etc/group; do
  cp -pf "$F" "$OUT/etc/" 2>/dev/null
done

# --- 3. Logs (four independent ways, so one failure cannot lose them)
echo "[*] Logs from $LOGDIR ..."
tar czf  "$OUT/logs/scratchlog_all.tgz" -C "$SCRATCH" log 2>"$OUT/logs/tarA.err"
tar czhf "$OUT/logs/varlog_deref.tgz"   -C /var log      2>"$OUT/logs/tarB.err"
for L in auth shell hostd hostd-probe vpxa vobd vmkernel vmkwarning vmksummary rhttpproxy syslog fdm lifecycle esxupdate; do
  cp -pf "$LOGDIR/${L}.log"  "$OUT/logs/" 2>/dev/null
  cp -pf "$LOGDIR/${L}".*.gz "$OUT/logs/" 2>/dev/null
  cp -pf "/var/log/${L}.log" "$OUT/logs/varlog_${L}.log" 2>/dev/null
done
ls -la /var/run/log > "$OUT/logs/_varrunlog_listing.txt" 2>&1

# --- 4. Datastore sweep (listing only; nothing is opened for writing)
echo "[*] Datastore sweep (this can take a few minutes) ..."
find /vmfs/volumes "$SCRATCH" / -maxdepth 4 \( \
      -iname '*.440vk7' -o -iname '*.6n6io2' -o -iname '*README*' -o -iname '*RECOVER*' -o \
      -iname '*RESTORE*' -o -iname '*DECRYPT*' -o -iname '*.txt' -newer /etc/passwd \) 2>/dev/null \
      | sort -u | head -5000 > "$OUT/datastore/ransom_markers.txt"
find /vmfs/volumes -maxdepth 3 -type d 2>/dev/null | while read D; do
  echo "### $D"; ls -lae "$D" 2>/dev/null || ls -la "$D" 2>/dev/null
done > "$OUT/datastore/vm_folder_listing.txt"
find /vmfs/volumes / -maxdepth 3 -type f \( -iname '*README*' -o -iname '*RECOVER*' -o -iname '*RESTORE*' \) 2>/dev/null | head -5 | \
  while read N; do { echo "===== $N ====="; head -c 20000 "$N"; echo; } >> "$OUT/datastore/ransom_notes.txt" 2>/dev/null; done
echo "== invalid VMs ==" > "$OUT/datastore/invalid_vm_reason.txt"
for ID in $(vim-cmd vmsvc/getallvms 2>&1 | sed -n "s/^Skipping invalid VM '\([0-9]*\)'.*/\1/p"); do
  echo "---- vmid $ID ----" >> "$OUT/datastore/invalid_vm_reason.txt"
  vim-cmd vmsvc/get.config "$ID" 2>&1 | head -6 >> "$OUT/datastore/invalid_vm_reason.txt"
done
find /vmfs/volumes -maxdepth 3 -iname 'vmware*.log' 2>/dev/null | head -200 | while read VL; do
  D2=$(basename "$(dirname "$VL")"); B=$(basename "$VL")
  cp -pf "$VL" "$OUT/vmlogs/${D2}__${B}" 2>/dev/null
done
# encryptor hunt: recent scripts/binaries in datastores, /tmp, scratch and /
find /vmfs/volumes /tmp "$SCRATCH" -maxdepth 4 -type f -mtime -21 \( -name '*.sh' -o -name '*.py' -o \
      -name '*.elf' -o -name '*.bin' -o -name '*.out' -o -iname '*lock*' -o -iname '*crypt*' -o ! -name '*.*' \) 2>/dev/null \
      | grep -v -E '\.(vmdk|vmx|nvram|vmsd|vmxf|log|vswp)$' | head -500 > "$OUT/datastore/recent_executables.txt"
find / -maxdepth 2 -type f -mtime -21 2>/dev/null | grep -v -E '^/(proc|dev|vmfs)' | head -300 >> "$OUT/datastore/recent_executables.txt"
while read E; do
  [ -f "$E" ] && [ "$(wc -c < "$E" 2>/dev/null)" -lt 52428800 ] 2>/dev/null && \
    { echo "== $E =="; ls -la "$E"; sha256sum "$E" 2>/dev/null; } >> "$OUT/datastore/recent_executables_hashes.txt" 2>/dev/null
done < "$OUT/datastore/recent_executables.txt"
{ echo "== snapshot removal =="; grep -rhI "snapshot.removeall\|Remove all snapshots" "$LOGDIR" 2>/dev/null | head -40
  echo; echo "== execInstalledOnly =="; grep -rhI "execInstalledOnly" "$LOGDIR" 2>/dev/null | head -20
  echo; echo "== power-off / kill =="; grep -rhI "vmsvc/power.off\|esxcli vm process kill\|power.shutdown" "$LOGDIR" 2>/dev/null | head -60
  echo; echo "== SSH / shell enable =="; grep -rhI "SSH access has been enabled\|ESXi Shell .* enabled\|TSM-SSH" "$LOGDIR" 2>/dev/null | head -40
} > "$OUT/datastore/detonation_evidence.txt" 2>&1

# --- 5. Package
FINAL="$OUTBASE/ir_${HOST}_${NOWZ}.tgz"
tar czf "$FINAL" -C "$OUTBASE" "ir_${HOST}_${NOWZ}" 2>/dev/null

echo
echo "================= [CHECK before sending] ================="
for L in auth shell hostd vobd vmkernel; do
  printf '[CHECK] %-12s %s bytes\n' "$L.log" "$(wc -c < "$OUT/logs/${L}.log" 2>/dev/null || echo 0)"
done
echo "[CHECK] ransom-marker paths : $(wc -l < "$OUT/datastore/ransom_markers.txt" 2>/dev/null || echo 0)"
echo "[CHECK] shell history bytes : $(wc -c < "$OUT/etc/shell_histories.txt" 2>/dev/null || echo 0)"
echo "============================================================"
ls -la "$FINAL"
sha256sum "$FINAL" 2>/dev/null
echo "Send this ONE file to your IR team. You can delete the folder $OUT afterwards."
}

case "$0" in
  *esxi_collect*) main "$@" ;;
  *) echo "Save this as esxi_collect.sh and run: sh ./esxi_collect.sh" ;;
esac
