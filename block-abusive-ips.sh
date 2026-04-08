#!/usr/bin/env bash
# =============================================================================
# block-abusive-ips.sh
#
# Reads a list of abusive IPs and:
#   - block-all : immediately blocks every IP in the list via iptables
#   - monitor   : watches the web server access log in real-time and blocks
#                 any listed IP the moment it makes a request
#   - unblock   : removes all rules added by this script
#   - status    : shows currently blocked IPs
#
# Usage:
#   sudo ./block-abusive-ips.sh block-all
#   sudo ./block-abusive-ips.sh monitor
#   sudo ./block-abusive-ips.sh unblock
#   sudo ./block-abusive-ips.sh status
#
# Requirements: iptables, tail, awk (all standard on Linux)
# =============================================================================

# -----------------------------------------------------------------------------
# CONFIGURATION — adjust these to match your setup
# -----------------------------------------------------------------------------

# File containing one IP per line (blank lines and #comments are ignored)
IP_LIST_FILE="/etc/abusive-ips.txt"

# Web server access log to monitor
# Apache default : /var/log/apache2/access.log
# Nginx default  : /var/log/nginx/access.log
ACCESS_LOG="/var/log/nginx/access.log"

# iptables chain name used by this script (makes unblocking clean and safe)
CHAIN_NAME="ABUSIVE_IPS"

# Log file for this script's actions
SCRIPT_LOG="/var/log/block-abusive-ips.log"

# -----------------------------------------------------------------------------
# HELPERS
# -----------------------------------------------------------------------------

log() {
    local msg="[$(date '+%Y-%m-%d %H:%M:%S')] $*"
    echo "$msg"
    echo "$msg" >> "$SCRIPT_LOG"
}

require_root() {
    if [[ $EUID -ne 0 ]]; then
        echo "Error: this script must be run as root (use sudo)."
        exit 1
    fi
}

ensure_chain() {
    if ! iptables -L "$CHAIN_NAME" -n &>/dev/null; then
        iptables -N "$CHAIN_NAME"
        log "Created iptables chain: $CHAIN_NAME"
    fi
    # Hook our chain into INPUT if not already there
    if ! iptables -C INPUT -j "$CHAIN_NAME" &>/dev/null; then
        iptables -I INPUT -j "$CHAIN_NAME"
        log "Hooked $CHAIN_NAME into INPUT chain"
    fi
}

is_blocked() {
    local ip="$1"
    iptables -L "$CHAIN_NAME" -n | grep -q "$ip"
}

block_ip() {
    local ip="$1"
    local reason="${2:-abusive-ip-list}"

    # Basic IP format validation
    if ! [[ "$ip" =~ ^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}(/[0-9]{1,2})?$ ]]; then
        log "SKIP  invalid IP format: $ip"
        return
    fi

    if is_blocked "$ip"; then
        return  # already blocked, no noise
    fi

    iptables -A "$CHAIN_NAME" -s "$ip" -j DROP
    log "BLOCKED $ip ($reason)"
}

load_ip_list() {
    if [[ ! -f "$IP_LIST_FILE" ]]; then
        log "ERROR: IP list file not found: $IP_LIST_FILE"
        exit 1
    fi
    # Strip comments, blank lines, and leading/trailing whitespace
    grep -v '^\s*#' "$IP_LIST_FILE" | grep -v '^\s*$' | awk '{print $1}'
}

# -----------------------------------------------------------------------------
# COMMANDS
# -----------------------------------------------------------------------------

cmd_block_all() {
    require_root
    ensure_chain

    local count=0
    while IFS= read -r ip; do
        block_ip "$ip" "batch-import"
        (( count++ ))
    done < <(load_ip_list)

    log "block-all complete — processed $count entries from $IP_LIST_FILE"
}

cmd_monitor() {
    require_root
    ensure_chain

    if [[ ! -f "$ACCESS_LOG" ]]; then
        log "ERROR: access log not found: $ACCESS_LOG"
        exit 1
    fi

    # Pre-load list into an associative array for O(1) lookup
    declare -A abusive_ips
    while IFS= read -r ip; do
        [[ -n "$ip" ]] && abusive_ips["$ip"]=1
    done < <(load_ip_list)

    local list_size="${#abusive_ips[@]}"
    log "monitor started — watching $ACCESS_LOG for $list_size listed IPs"

    # Watch log in real-time; extract the first field (IP) from each new line
    tail -F "$ACCESS_LOG" 2>/dev/null | awk '{print $1}' | while read -r ip; do
        if [[ -n "${abusive_ips[$ip]}" ]]; then
            block_ip "$ip" "hit-detected"
        fi
    done
}

cmd_unblock() {
    require_root

    if iptables -L "$CHAIN_NAME" -n &>/dev/null; then
        iptables -D INPUT -j "$CHAIN_NAME" 2>/dev/null
        iptables -F "$CHAIN_NAME"
        iptables -X "$CHAIN_NAME"
        log "unblock complete — removed chain $CHAIN_NAME and all its rules"
    else
        log "Nothing to unblock — chain $CHAIN_NAME does not exist"
    fi
}

cmd_status() {
    require_root

    if ! iptables -L "$CHAIN_NAME" -n &>/dev/null; then
        echo "Chain $CHAIN_NAME does not exist. No IPs are currently blocked by this script."
        exit 0
    fi

    echo "=== IPs blocked by $CHAIN_NAME ==="
    iptables -L "$CHAIN_NAME" -n --line-numbers | grep DROP | awk '{print NR". "$5}'
    local count
    count=$(iptables -L "$CHAIN_NAME" -n | grep -c DROP || true)
    echo "--- Total: $count blocked IPs ---"
}

# -----------------------------------------------------------------------------
# ENTRY POINT
# -----------------------------------------------------------------------------

case "${1:-}" in
    block-all) cmd_block_all ;;
    monitor)   cmd_monitor ;;
    unblock)   cmd_unblock ;;
    status)    cmd_status ;;
    *)
        echo "Usage: sudo $0 {block-all|monitor|unblock|status}"
        echo ""
        echo "  block-all  Block every IP in the list immediately"
        echo "  monitor    Watch the access log and block listed IPs on first hit"
        echo "  unblock    Remove all rules added by this script"
        echo "  status     List currently blocked IPs"
        exit 1
        ;;
esac

