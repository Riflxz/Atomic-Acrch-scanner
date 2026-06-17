#!/bin/bash

# ==============================================================================
# Atomic Arch Malware Scanner v2
# Auto-scan indikasi infeksi campaign "Atomic Arch" (Juni 2026)
# Embedded IoCs — no download needed. Read-only, no file changes.
# ==============================================================================

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
BOLD='\033[1m'
NC='\033[0m'

DANGER=0
WARN=0

echo -e "${CYAN}====================================================${NC}"
echo -e "${CYAN}      Atomic Arch Malware Scanner v2                 ${NC}"
echo -e "${CYAN}====================================================${NC}\n"

if [ "$EUID" -ne 0 ]; then
  echo -e "${YELLOW}[!] Jalankan dengan sudo untuk scan maksimal (eBPF, log, kernel).${NC}\n"
fi

USER_HOME=$(eval echo "~${SUDO_USER:-$USER}")
TODAY=$(date +%s)
SCAN_DATE=$(date +%Y-%m-%d)

# ========== IoC DATABASE (embedded) ==========

ATOMIC_NPM_PACKAGES=(
  "atomic-lockfile"
  "js-digest"
  "lockfile-js"
  "nextfile-js"
)

ATOMIC_NPM_PUBLISHER="herbsobering"

CHAOS_RAT_IP="130.162.225.47"
CHAOS_RAT_PORT="8080"
CHAOS_RAT_BIN="/tmp/systemd-initd"

C2_ONION="olrh4mibs62l6kkuvvjyc5lrercqg5tz543r4lsw3o6mh5qb7g7sneid.onion"
C2_UPLOAD_DOMAIN="temp.sh"
C2_UPLOAD_PATH="/upload"

DEPS_SHA256="6144d433f8a0316869877b5f834c801251bbb936e5f1577c5680878c7443c98b"
DEPS_MD5="42b59fdbe1b72895b2951412222ebf40"
DIGEST_SHA256="7883bda1ff15425f2dbe622c45a3ae105ddfa6175009bbf0b0cad9bf5c79b316"
COINMINER_SHA256="47893d9badc38c54b71321263ce8178c1abb10396e0aadf9793e61ec8829e204"

BPF_PINNED_PATHS=(
  "/sys/fs/bpf/hidden_pids"
  "/sys/fs/bpf/hidden_names"
  "/sys/fs/bpf/hidden_inodes"
)

KNOWN_MALICIOUS_AUR=(
  "gnome-randr-rust" "alvr" "runescape-launcher" "oracle-bin"
  "ledger-udev-bin" "minitube" "ktea" "fastjet" "lowfi-bin"
  "gnutls3.8.9" "autologin--" "premake-git" "vim-pythonhelper"
  "flashfocus" "efiboots-git" "meteo" "yy" "sshuttlee-bin"
  "guiscrcpy" "keepassx2" "python-starsessions"
  "python-apt" "python-cerealizer" "python-orange"
  "python-affine" "python-axolotl-git" "python-django-modelcluster"
  "python-django-rest-knox" "python-future" "python-tradingeconomics"
  "python-nipype" "python-rembg"
  "nextcloud-git" "nextcloud-app-integration-google"
  "nextcloud-app-repod" "nextcloud-app-facerecognition"
  "nextcloud-app-audioplayer" "nextcloud-app-twofactor-gateway"
  "nextcloud-app-gpoddersync"
)

MALICIOUS_AUR_ACCOUNTS=(
  "krisztinavarga" "franziskaweber" "tobiaswesterburg"
  "ellenmyklebust" "custodiatovar" "veramagalhaes"
  "dafneprats" "andremonnet" "robertwalter" "grecaarmellini"
)

# ========== HELPERS ==========

log_info()  { echo -e " ${CYAN}[*]${NC} $1"; }
log_ok()    { echo -e " ${GREEN}[OK]${NC} $1"; }
log_warn()  { echo -e " ${YELLOW}[WARN]${NC} $1"; ((WARN++)); }
log_danger(){ echo -e " ${RED}[DANGER]${NC} $1"; ((DANGER++)); }
log_skip()  { echo -e " ${YELLOW}[SKIP]${NC} $1"; }
log_sub()   { echo -e "       $1"; }
separator() { echo ""; }

section() {
  echo -e "${CYAN}────────────────────────────────────────────────────${NC}"
  echo -e "${CYAN}  [$1/${TOTAL_CHECKS}] $2${NC}"
  echo -e "${CYAN}────────────────────────────────────────────────────${NC}"
}

TOTAL_CHECKS=11

# ========== CHECK 1: Pacman Log ==========
check_pacman_log() {
  section 1 "Histori Instalasi Pacman"

  if [ ! -f /var/log/pacman.log ]; then
    log_skip "/var/log/pacman.log tidak ditemukan"
    separator
    return
  fi

  local START_DATE=$(date -d "4 days ago" +%Y-%m-%d)
  local END_DATE=$(date +%Y-%m-%d)

  local INSTALLED=$(grep -E "\[ALPM\] (installed|upgraded)" /var/log/pacman.log \
    | awk -v start="$START_DATE" -v end="$END_DATE" \
    '$1 >= start && $1 <= end')

  if [ -z "$INSTALLED" ]; then
    log_ok "Tidak ada aktivitas instalasi/update dalam 4 hari terakhir."
    separator
    return
  fi

  local AUR_INSTALLED=$(pacman -Qm 2>/dev/null | awk '{print $1}')

  echo " Paket yg diinstall/diupgrade sejak $START_DATE hingga $END_DATE:"
  echo "$INSTALLED" | while IFS= read -r line; do
    local pkg=$(echo "$line" | awk '{print $4}')
    if echo "$AUR_INSTALLED" | grep -q -F "$pkg" 2>/dev/null; then
      log_warn "AUR package: $line"
    fi
  done

  echo ""
  log_info "Total baris: $(echo "$INSTALLED" | wc -l) (lihat detail dengan: grep ALPM /var/log/pacman.log)"
  separator
}

# ========== CHECK 2: Known Compromised AUR ==========
check_known_packages() {
  section 2 "Paket AUR Terkompromi (Known Malicious List)"

  if ! command -v pacman &>/dev/null; then
    log_skip "pacman tidak tersedia"
    separator
    return
  fi

  local INSTALLED=$(pacman -Qm 2>/dev/null | awk '{print $1}')
  if [ -z "$INSTALLED" ]; then
    log_ok "Tidak ada paket AUR terinstall."
    separator
    return
  fi

  local FOUND=0
  for pkg in "${KNOWN_MALICIOUS_AUR[@]}"; do
    if echo "$INSTALLED" | grep -q -F "$pkg"; then
      log_danger "Paket terkompromi TERINSTALL: $pkg"
      FOUND=1
    fi
  done

  if [ $FOUND -eq 0 ]; then
    log_ok "Tidak ada paket dari known malicious list yg terinstall."
  fi

  echo ""
  log_info "Total paket AUR terinstall: $(echo "$INSTALLED" | wc -l)"
  log_info "Cek manual: pacman -Qm"

  local ORPHANS=$(pacman -Qtdq 2>/dev/null)
  if [ -n "$ORPHANS" ]; then
    log_warn "Ada $(echo "$ORPHANS" | wc -l) paket orphan (ditinggalkan):"
    echo "$ORPHANS" | head -n 5 | while IFS= read -r p; do log_sub " - $p"; done
    log_sub "... (lihat semua: pacman -Qtdq)"
  fi

  separator
}

# ========== CHECK 3: Chaos RAT ==========
check_chaos_rat() {
  section 3 "Chaos RAT (/tmp/systemd-initd & C2)"

  if [ -f "$CHAOS_RAT_BIN" ]; then
    log_danger "Ditemukan binary Chaos RAT: $CHAOS_RAT_BIN"
    local C2_CHECK=$(ss -tpn 2>/dev/null | grep "$CHAOS_RAT_IP:$CHAOS_RAT_PORT" 2>/dev/null)
    if [ -n "$C2_CHECK" ]; then
      log_danger "Koneksi aktif ke C2 Chaos RAT ($CHAOS_RAT_IP:$CHAOS_RAT_PORT)"
    else
      log_warn "Binary ada tapi tidak terdeteksi koneksi C2 aktif."
    fi
  else
    log_ok "Tidak ditemukan $CHAOS_RAT_BIN"
  fi

  local CHAOS_CONN=$(ss -tpn 2>/dev/null | grep "$CHAOS_RAT_IP" 2>/dev/null)
  if [ -n "$CHAOS_CONN" ] && [ ! -f "$CHAOS_RAT_BIN" ]; then
    log_danger "Koneksi ke IP C2 Chaos RAT ($CHAOS_RAT_IP) terdeteksi!"
    echo "$CHAOS_CONN"
  fi

  separator
}

# ========== CHECK 4: Malicious NPM/Bun Cache ==========
check_npm_cache() {
  section 4 "Cache NPM/Bun (atomic-lockfile, js-digest dll)"

  local FOUND=0
  for pkg in "${ATOMIC_NPM_PACKAGES[@]}"; do
    local PATHS=(
      "$USER_HOME/.npm/_cacache"
      "$USER_HOME/.bun/install/cache"
      "$USER_HOME/.cache/yay"
      "$USER_HOME/.cache/paru"
      "/tmp"
    )
    for dir in "${PATHS[@]}"; do
      local RESULT=$(find "$dir" -maxdepth 3 -type f -name "*$pkg*" 2>/dev/null)
      if [ -n "$RESULT" ]; then
        log_danger "Ditemukan jejak '$pkg' di: $dir"
        echo "$RESULT" | head -n 3 | while IFS= read -r f; do log_sub " - $f"; done
        FOUND=1
      fi
    done
  done

  if [ $FOUND -eq 0 ]; then
    log_ok "Tidak ada jejak paket NPM/Bun mencurigakan."
  fi

  separator
}

# ========== CHECK 5: Infostealer Binary 'deps' ==========
check_deps_binary() {
  section 5 "Binary 'deps' (Infostealer ELF)"

  local SEARCH_PATHS=(
    "/tmp"
    "$USER_HOME/.local/share"
    "$USER_HOME/.config"
    "$USER_HOME/.npm"
    "$USER_HOME/.bun"
    "/var/lib"
    "/usr/bin"
  )

  local FOUND=0
  for dir in "${SEARCH_PATHS[@]}"; do
    local RESULT=$(find "$dir" -maxdepth 3 -type f -name "deps" 2>/dev/null)
    if [ -n "$RESULT" ]; then
      log_danger "Ditemukan binary 'deps' di: $dir"
      echo "$RESULT" | while IFS= read -r f; do
        log_sub " - $f"
        if command -v sha256sum &>/dev/null; then
          local HASH=$(sha256sum "$f" 2>/dev/null | awk '{print $1}')
          if [ "$HASH" = "$DEPS_SHA256" ]; then
            log_danger "   >> SHA256 cocok dengan payload Atomic Arch!"
          else
            log_warn "   >> SHA256: $HASH (tidak cocok dgn known hash, tp tetap mencurigakan)"
          fi
        fi
      done
      FOUND=1
    fi
  done

  if [ $FOUND -eq 0 ]; then
    log_ok "Tidak ditemukan binary 'deps' mencurigakan."
  fi

  local MONERO=$(find /usr/bin /usr/local/bin -name "monero-wallet-gui" 2>/dev/null)
  if [ -n "$MONERO" ]; then
    log_warn "Ditemukan monero-wallet-gui — bisa jadi coinminer payload: $MONERO"
  fi

  separator
}

# ========== CHECK 6: eBPF Rootkit ==========
check_ebpf_rootkit() {
  section 6 "eBPF Rootkit (Pinned Maps & BPF Programs)"

  if [ "$EUID" -ne 0 ]; then
    log_skip "Membutuhkan root. Jalankan dengan sudo."
    separator
    return
  fi

  local BPF_DETECTED=0

  for path in "${BPF_PINNED_PATHS[@]}"; do
    if [ -f "$path" ] || [ -d "$path" ]; then
      log_danger "Ditemukan pinned BPF map mencurigakan: $path"
      BPF_DETECTED=1
    fi
  done

  if command -v bpftool &>/dev/null; then
    local PROG_COUNT=$(bpftool prog show 2>/dev/null | grep -c "^[0-9]")
    if [ "$PROG_COUNT" -gt 0 ]; then
      log_info "Program eBPF aktif: $PROG_COUNT"
      bpftool prog show 2>/dev/null | while IFS= read -r line; do
        if echo "$line" | grep -qE "kprobe|tracepoint|fentry|fexit"; then
          log_warn "BPF hook: $line"
        fi
      done
    else
      log_ok "Tidak ada program eBPF aktif."
    fi

    local MAP_COUNT=$(bpftool map show 2>/dev/null | grep -c "^[0-9]")
    log_info "Map eBPF aktif: $MAP_COUNT"
  else
    log_skip "'bpftool' tidak terinstall. Install dgn: sudo pacman -S bpftool"
  fi

  local BIN_HINTS=$(find /proc/*/exe 2>/dev/null | while IFS= read -r f; do
    local LINK=$(readlink "$f" 2>/dev/null)
    echo "$LINK" | grep -q "bpf\|ebpf\|scales\|rootkit" && echo "$LINK"
  done)
  if [ -n "$BIN_HINTS" ]; then
    log_warn "Proses dengan nama terkait eBPF terdeteksi:"
    echo "$BIN_HINTS"
  fi

  if [ $BPF_DETECTED -eq 0 ]; then
    log_ok "Tidak ada indikasi eBPF rootkit."
  fi

  separator
}

# ========== CHECK 7: Systemd Persistence ==========
check_systemd_persistence() {
  section 7 "Systemd Persistence (Service Unit Baru)"

  local SUSPECT_COUNT=0

  local SYSTEM_SERVICES=$(find /etc/systemd/system -name "*.service" -type f 2>/dev/null)
  local USER_SERVICES=$(find "$USER_HOME/.config/systemd/user" -name "*.service" -type f 2>/dev/null)

  for svc in $SYSTEM_SERVICES $USER_SERVICES; do
    local CONTENT=$(cat "$svc" 2>/dev/null)
    if echo "$CONTENT" | grep -qi "restart=always"; then
      if echo "$CONTENT" | grep -qi "/dev/null\|/var/lib/\|$USER_HOME/"; then
        log_warn "Service mencurigakan: $svc"
        log_sub "   Exec: $(echo "$CONTENT" | grep ExecStart=)"
        ((SUSPECT_COUNT++))
      fi
    fi
  done

  if [ $SUSPECT_COUNT -eq 0 ]; then
    log_ok "Tidak ada service systemd mencurigakan."
  fi

  if command -v systemctl &>/dev/null; then
    local FAILED=$(systemctl --failed --no-legend 2>/dev/null | awk '{print $1, $2}')
    if [ -n "$FAILED" ]; then
      log_warn "Service yg gagal (mungkin persistence rusak):"
      echo "$FAILED" | head -n 3 | while IFS= read -r l; do log_sub " - $l"; done
    fi
  fi

  separator
}

# ========== CHECK 8: Cron & Shell RC ==========
check_cron_shellrc() {
  section 8 "Cron Jobs & Shell RC Files"

  local FOUND=0

  while IFS= read -r user_cron; do
    if [ -f "$user_cron" ]; then
      local CONTENT=$(cat "$user_cron" 2>/dev/null)
      if echo "$CONTENT" | grep -qE "curl|wget|bash.*http|/tmp/"; then
        log_warn "Crontab $user_cron mengandung perintah mencurigakan:"
        echo "$CONTENT" | grep -E "curl|wget|bash.*http|/tmp/" | head -n 3
        ((FOUND++))
      fi
    fi
  done < <(ls /var/spool/cron/ 2>/dev/null || true)

  local CRON_DIRS=("/etc/cron.hourly" "/etc/cron.daily" "/etc/cron.weekly" "/etc/cron.monthly" "/etc/cron.d")
  for dir in "${CRON_DIRS[@]}"; do
    local SCRIPTS=$(find "$dir" -type f -executable 2>/dev/null)
    for sc in $SCRIPTS; do
      local CONTENT=$(cat "$sc" 2>/dev/null)
      if echo "$CONTENT" | grep -qE "curl|wget|bash.*http|/tmp/"; then
        log_warn "Script cron mencurigakan: $sc"
        ((FOUND++))
      fi
    done
  done

  local RC_FILES=("$USER_HOME/.bashrc" "$USER_HOME/.zshrc" "$USER_HOME/.profile")
  for rc in "${RC_FILES[@]}"; do
    if [ -f "$rc" ]; then
      local CONTENT=$(cat "$rc" 2>/dev/null)
      if echo "$CONTENT" | grep -qE "curl.*bash|wget.*-O|/tmp/|eval.*http"; then
        log_warn "RC file mengandung remote execution: $rc"
        echo "$CONTENT" | grep -E "curl.*bash|wget.*-O|/tmp/|eval.*http" | head -n 3
        ((FOUND++))
      fi
    fi
  done

  if [ $FOUND -eq 0 ]; then
    log_ok "Tidak ada cron/RC file mencurigakan."
  fi

  separator
}

# ========== CHECK 9: Network & Processes ==========
check_network_process() {
  section 9 "Koneksi Jaringan & Proses Mencurigakan"

  local FOUND=0

  if command -v ss &>/dev/null; then
    local ESTAB=$(ss -tpn state established 2>/dev/null | grep -v "^State\|LISTEN")
    local C2_HITS=$(echo "$ESTAB" | grep -E "$C2_ONION|$CHAOS_RAT_IP|$C2_UPLOAD_DOMAIN" 2>/dev/null)

    if [ -n "$C2_HITS" ]; then
      log_danger "Koneksi ke C2/infrastructure terdeteksi:"
      echo "$C2_HITS" | while IFS= read -r l; do log_sub " $l"; done
      ((FOUND++))
    fi

    local HIGH_PORTS=$(ss -tlnp 2>/dev/null | awk 'NR>1 && /:[0-9]+ /' | awk -F: '$NF > 10000 && $NF ~ /^[0-9]+/' 2>/dev/null)
    if [ -n "$HIGH_PORTS" ]; then
      log_warn "Port >10000 terbuka (mungkin persistence/C2):"
      echo "$HIGH_PORTS" | head -n 3 | while IFS= read -r l; do log_sub " $l"; done
    fi
  fi

  if command -v ps &>/dev/null; then
    local DEPS_PROC=$(ps aux 2>/dev/null | grep -E "[d]eps" | grep -v "aur_scanner")
    if [ -n "$DEPS_PROC" ]; then
      log_danger "Proses 'deps' sedang berjalan!"
      echo "$DEPS_PROC"
      ((FOUND++))
    fi

    local TOR_PROC=$(ps aux 2>/dev/null | grep -E "[t]or.*expert|tor.*bundle" | grep -v "grep")
    if [ -n "$TOR_PROC" ]; then
      log_warn "Proses Tor expert bundle terdeteksi (digunakan sbg transport C2):"
      echo "$TOR_PROC"
    fi

    local SUSP_PROC=$(ps aux 2>/dev/null | grep -E "/tmp/[/a-zA-Z0-9_-]{16,}" | grep -v "grep")
    if [ -n "$SUSP_PROC" ]; then
      log_warn "Proses dari path acak di /tmp:"
      echo "$SUSP_PROC"
    fi
  fi

  local CACHE_DIRS=("$USER_HOME/.npm/_cacache" "$USER_HOME/.bun/install/cache")
  for dir in "${CACHE_DIRS[@]}"; do
    local MATCH=$(find "$dir" -maxdepth 3 -type f \( -name "*.tgz" -o -name "*.tar.gz" \) -newermt "4 days ago" 2>/dev/null \
      | while IFS= read -r f; do
        local NAME=$(basename "$f" | tr '[:upper:]' '[:lower:]')
        local MATCHED=0
        for pkg in "${ATOMIC_NPM_PACKAGES[@]}"; do
          if echo "$NAME" | grep -q "$pkg"; then
            MATCHED=1
            break
          fi
        done
        [ $MATCHED -eq 1 ] && echo "$f"
      done)
    if [ -n "$MATCH" ]; then
      log_danger "Paket npm mencurigakan baru di cache:"
      echo "$MATCH"
      ((FOUND++))
    fi
  done

  if [ $FOUND -eq 0 ]; then
    log_ok "Tidak ada koneksi/proses mencurigakan."
  fi

  separator
}

# ========== CHECK 10: SSH & Credentials ==========
check_ssh_creds() {
  section 10 "SSH Keys & Credentials"

  local FOUND=0

  local SSH_DIR="$USER_HOME/.ssh"
  if [ -d "$SSH_DIR" ]; then
    local AUTH_KEYS="$SSH_DIR/authorized_keys"
    if [ -f "$AUTH_KEYS" ]; then
      local MOD_TIME=$(stat -c %Y "$AUTH_KEYS" 2>/dev/null)
      if [ -n "$MOD_TIME" ]; then
        local DIFF=$(( (TODAY - MOD_TIME) / 86400 ))
        if [ "$DIFF" -le 4 ]; then
          log_warn "authorized_keys dimodifikasi dlm 4 hari terakhir!"
          log_sub "  File: $AUTH_KEYS"
          log_sub "  Isi:"
          cat "$AUTH_KEYS" | while IFS= read -r k; do
            local KEY_TYPE=$(echo "$k" | awk '{print $1}')
            local KEY_COMMENT=$(echo "$k" | awk '{print $3}')
            log_sub "    $KEY_TYPE $KEY_COMMENT"
          done
          ((FOUND++))
        fi
      fi
    fi

    local HAS_KEYS=$(find "$SSH_DIR" -name "id_*" -type f 2>/dev/null | grep -v ".pub$")
    if [ -n "$HAS_KEYS" ]; then
      log_info "Private SSH keys ditemukan:"
      find "$SSH_DIR" -name "id_*" -type f | grep -v ".pub$" | head -n 5 \
        | while IFS= read -r f; do log_sub " - $f"; done
    fi

    local SSH_CFG="$SSH_DIR/config"
    if [ -f "$SSH_CFG" ]; then
      local MOD_TIME=$(stat -c %Y "$SSH_CFG" 2>/dev/null)
      local DIFF=$(( (TODAY - MOD_TIME) / 86400 ))
      if [ "$DIFF" -le 4 ]; then
        log_warn "~/.ssh/config dimodifikasi dlm 4 hari terakhir"
        ((FOUND++))
      fi
    fi
  fi

  local GIT_CRED="$USER_HOME/.git-credentials"
  if [ -f "$GIT_CRED" ]; then
    log_warn ".git-credentials ditemukan (token GitHub terpapar)"
    log_sub "  $GIT_CRED"
  fi

  if [ $FOUND -eq 0 ]; then
    log_ok "Tidak ada anomali SSH/credentials."
  fi

  separator
}

# ========== CHECK 11: SUID & Kernel Modules ==========
check_suid_kernel() {
  section 11 "SUID Binaries & Kernel Modules"

  local FOUND=0

  if command -v find &>/dev/null; then
    local NEW_SUID=$(find /usr/bin /usr/local/bin /usr/sbin -type f -perm -4000 -newermt "4 days ago" 2>/dev/null)
    if [ -n "$NEW_SUID" ]; then
      log_warn "SUID binary baru (dlm 4 hari):"
      echo "$NEW_SUID" | while IFS= read -r f; do log_sub " - $f"; done
      ((FOUND++))
    fi
  fi

  if [ "$EUID" -eq 0 ] && command -v lsmod &>/dev/null; then
    local MODS=$(lsmod 2>/dev/null)
    local SUSP_MODS=$(echo "$MODS" | grep -iE "hiding|stealth|hook|keylog" 2>/dev/null)
    if [ -n "$SUSP_MODS" ]; then
      log_warn "Kernel module mencurigakan:"
      echo "$SUSP_MODS"
      ((FOUND++))
    fi

    local NEW_MOD=$(find /lib/modules/$(uname -r) -name "*.ko*" -newermt "4 days ago" 2>/dev/null)
    if [ -n "$NEW_MOD" ]; then
      log_warn "Kernel module baru (dlm 4 hari):"
      echo "$NEW_MOD" | head -n 5
    fi
  fi

  if [ $FOUND -eq 0 ]; then
    log_ok "Tidak ada SUID/Kernel module mencurigakan."
  fi

  separator
}

# ========== MAIN ==========

check_pacman_log
check_known_packages
check_chaos_rat
check_npm_cache
check_deps_binary
check_ebpf_rootkit
check_systemd_persistence
check_cron_shellrc
check_network_process
check_ssh_creds
check_suid_kernel

# ========== SUMMARY ==========

echo -e "${CYAN}====================================================${NC}"
echo -e "${CYAN}  HASIL SCAN: $SCAN_DATE${NC}"
echo -e "${CYAN}====================================================${NC}"
echo ""

if [ $DANGER -gt 0 ]; then
  echo -e " ${RED}${BOLD}DANGER : $DANGER${NC} — indikasi infeksi positif"
  echo -e " ${YELLOW}${BOLD}WARN   : $WARN${NC} — perlu investigasi manual"
  echo ""
  echo -e "${RED}[!!!] SISTEM TERINDIKASI POSITIF TERINFEKSI [!!!]${NC}"
  echo -e "Langkah:"
  echo -e "  1. Putuskan koneksi internet"
  echo -e "  2. Ganti semua password, SSH keys, token (dari device lain)"
  echo -e "  3. JANGAN cleanup manual (rootkit eBPF bisa bersembunyi)"
  echo -e "  4. Backup data penting lalu clean install OS"
elif [ $WARN -gt 0 ]; then
  echo -e " ${GREEN}${BOLD}DANGER : 0${NC}"
  echo -e " ${YELLOW}${BOLD}WARN   : $WARN${NC} — perlu dicek manual"
  echo ""
  echo -e "${YELLOW}[!] Tidak terdeteksi infeksi pasti, tapi ada temuan yg perlu diverifikasi.${NC}"
  echo -e "Lihat detail WARN di atas dan investigasi lebih lanjut."
else
  echo -e " ${GREEN}${BOLD}DANGER : 0${NC}"
  echo -e " ${GREEN}${BOLD}WARN   : 0${NC}"
  echo ""
  echo -e "${GREEN}[V] AMAN. Tidak ditemukan jejak malware.${NC}"
  echo -e "Tetap waspada & selalu review PKGBUILD sblm install dari AUR."
fi

echo ""
echo -e "${CYAN}====================================================${NC}"
echo -e "${CYAN}  Scan selesai.${NC}"
echo -e "${CYAN}====================================================${NC}"
