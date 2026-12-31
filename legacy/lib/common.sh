# common.sh — sourced by subcommand scripts. Not meant to run directly.
# Expects the caller to have set `set -euo pipefail`.

: "${OTP_HOME:="$HOME/.otp"}"
: "${OTP_STORE:="$OTP_HOME/secrets.txt"}"
: "${OTP_LIB:="$OTP_HOME/lib"}"

log() { printf '%s\n' "$*" >&2; }
die() { printf 'error: %s\n' "$*" >&2; exit 1; }

require_bins() {
  local missing=()
  for b in "$@"; do
    command -v "$b" >/dev/null || missing+=("$b")
  done
  if [[ ${#missing[@]} -gt 0 ]]; then
    die "missing: ${missing[*]}  (install via pacman / AUR)"
  fi
}

# ---------- store -------------------------------------------------------------
#
# Two modes, picked by which file exists:
#   plain    $OTP_STORE holds one otpauth:// URI per line
#   locked   $OTP_STORE.age holds the same lines, encrypted with age to a
#            YubiKey (one touch per read) and to a backup key
# When both files exist the locked one wins and the plain one is ignored.
#
# load_store reads the store into STORE_DATA, and save_store writes it back.
# In locked mode the decrypted lines stay in this process's memory and in
# pipes, never in a file. Feed loops with `< <(store_lines)`, not `<<<`: bash
# may back a here-string with a temporary file.

OTP_LOCKED="$OTP_STORE.age"
OTP_IDENTITY="${OTP_STORE%.txt}.identity"
OTP_RECIPIENTS="${OTP_STORE%.txt}.recipients"
# shellcheck disable=SC2034  # used by cmd-config.sh
OTP_BACKUP_KEY="${OTP_STORE%.txt}.backup-key.age"
STORE_DATA=""

store_is_locked() { [[ -f "$OTP_LOCKED" ]]; }

store_lines() { [[ -z "$STORE_DATA" ]] || printf '%s\n' "$STORE_DATA"; }

# Captured QR images hold secrets, so keep them in memory-backed storage.
private_tmpdir() { mktemp -d -p "${XDG_RUNTIME_DIR:-${TMPDIR:-/tmp}}" otp.XXXXXX; }

load_store() {
  mkdir -p "$(dirname "$OTP_STORE")"
  chmod 700 "$(dirname "$OTP_STORE")" 2>/dev/null || true
  if store_is_locked; then
    require_bins age
    [[ -f "$OTP_IDENTITY" ]] || die "the store is locked, but $OTP_IDENTITY is missing"
    if grep -q '^AGE-PLUGIN-YUBIKEY-' "$OTP_IDENTITY"; then
      require_bins age-plugin-yubikey
      log "Touch the YubiKey..."
    fi
    STORE_DATA="$(age -d -i "$OTP_IDENTITY" "$OTP_LOCKED")" \
      || die "could not unlock $OTP_LOCKED"
    [[ ! -f "$OTP_STORE" ]] \
      || log "warning: a plain-text copy is still at $OTP_STORE (see 'otp config wipe')"
  else
    if [[ ! -f "$OTP_STORE" ]]; then
      touch "$OTP_STORE"; chmod 600 "$OTP_STORE"
    fi
    STORE_DATA="$(cat "$OTP_STORE")"
  fi
}

# encrypt_store OUT -> encrypts STORE_DATA to every recipient. Needs no touch.
encrypt_store() {
  [[ -s "$OTP_RECIPIENTS" ]] || die "no recipients in $OTP_RECIPIENTS"
  store_lines | age -e -R "$OTP_RECIPIENTS" -o "$1"
}

# Replace the store in one rename, so an interrupted write leaves the old one.
save_store() {
  local target="$OTP_STORE" tmp
  store_is_locked && target="$OTP_LOCKED"
  tmp="$(mktemp "$target.new.XXXXXX")"
  if store_is_locked; then
    encrypt_store "$tmp" || { rm -f "$tmp"; die "encryption failed; store unchanged"; }
  else
    store_lines > "$tmp" || { rm -f "$tmp"; die "write failed; store unchanged"; }
  fi
  chmod 600 "$tmp"
  mv "$tmp" "$target"
}

urldecode() { local s="${1//+/ }"; printf '%b' "${s//%/\\x}"; }

detect_session() {
  if [[ -n "${WAYLAND_DISPLAY:-}" ]] || [[ "${XDG_SESSION_TYPE:-}" == wayland ]]; then
    echo wayland
  elif [[ -n "${DISPLAY:-}" ]]; then
    echo x11
  else
    echo unknown
  fi
}

# Write stdin to system clipboard
clipboard_write_text() {
  case "$(detect_session)" in
    wayland) require_bins wl-copy; wl-copy ;;
    x11)     require_bins xclip;   xclip -selection clipboard -in ;;
    *)       die "no display server (WAYLAND_DISPLAY / DISPLAY unset)" ;;
  esac
}

# Read current clipboard text to stdout (may be empty; never errors on missing)
clipboard_read_text() {
  case "$(detect_session)" in
    wayland) command -v wl-paste >/dev/null && wl-paste 2>/dev/null || true ;;
    x11)     command -v xclip    >/dev/null && xclip -selection clipboard -o 2>/dev/null || true ;;
    *)       return 0 ;;
  esac
}

clipboard_clear() {
  case "$(detect_session)" in
    wayland) command -v wl-copy >/dev/null && wl-copy --clear 2>/dev/null || true ;;
    x11)     command -v xclip   >/dev/null && printf '' | xclip -selection clipboard -in 2>/dev/null || true ;;
    *)       return 0 ;;
  esac
}

extract_label() {
  local uri="$1" raw
  raw="${uri#otpauth://*/}"
  raw="${raw%%\?*}"
  urldecode "$raw"
}

extract_param() {
  # extract_param URI NAME -> prints value (possibly empty). Always returns 0
  # so `set -e` callers don't abort when the key is absent.
  local uri="$1" key="$2" query p
  query="${uri#*\?}"
  IFS='&' read -ra parts <<< "$query"
  for p in "${parts[@]}"; do
    [[ "$p" == "$key"=* ]] && { printf '%s' "${p#*=}"; return 0; }
  done
  return 0
}

extract_secret() { extract_param "$1" secret; }

# append_uri URI
# Validates, dedupes against STORE_DATA, appends on new. Sets APPEND_STATUS to
#   added <label>   |   duplicate <label>   |   rejected <snippet>
# Call it directly, not in $(...): a subshell would lose the change.
append_uri() {
  local uri="$1" label
  case "$uri" in
    otpauth-migration://*) label='<migration-blob>' ;;
    otpauth://totp/*|otpauth://hotp/*) label="$(extract_label "$uri" 2>/dev/null || echo '?')" ;;
    *) APPEND_STATUS="rejected ${uri:0:60}..."; return 0 ;;
  esac
  if [[ $'\n'"$STORE_DATA"$'\n' == *$'\n'"$uri"$'\n'* ]]; then
    APPEND_STATUS="duplicate $label"
    return 0
  fi
  STORE_DATA+="${STORE_DATA:+$'\n'}$uri"
  APPEND_STATUS="added $label"
}

# process_uris [COUNT_VAR]
# Reads URIs from stdin, calls append_uri on each, prints a '✓/·/?' status
# line per URI, and saves the store if anything was added. If COUNT_VAR is the
# name of a variable in the caller's scope, the number of newly-added entries
# is added to it (so callers can aggregate across multiple captures — see
# cmd-reload.sh).
process_uris() {
  local ref="${1:-}"
  local added=0 uri
  while IFS= read -r uri; do
    [[ -z "$uri" ]] && continue
    append_uri "$uri"
    case "$APPEND_STATUS" in
      added*)     added=$((added+1)); printf '  ✓ %s\n' "$APPEND_STATUS" ;;
      duplicate*) printf '  · %s\n' "$APPEND_STATUS" ;;
      rejected*)  printf '  ? %s\n' "$APPEND_STATUS" ;;
    esac
  done
  [[ $added -eq 0 ]] || save_store
  [[ -z "$ref" ]] || printf -v "$ref" '%d' $(( ${!ref:-0} + added ))
}

# decode_image IMAGE_PATH -> prints URIs on stdout, one per line (empty if none)
decode_image() {
  require_bins zbarimg
  zbarimg --raw -q "$1" 2>/dev/null || true
}

# Expand any otpauth-migration:// lines currently in the store in-place.
# Backs up first. Prints a summary to stderr. No-op if no migration lines.
expand_migrations() {
  local migrations expanded other backup source="$OTP_STORE"
  migrations="$(store_lines | grep '^otpauth-migration://' || true)"
  [[ -z "$migrations" ]] && return 0
  require_bins python3

  expanded="$(printf '%s\n' "$migrations" | python3 "$OTP_LIB/migration.py")" \
    || die "migration decode failed"
  [[ -z "$expanded" ]] && return 0

  # In locked mode this copies the encrypted file, so the backup is locked too.
  store_is_locked && source="$OTP_LOCKED"
  backup="$source.bak.$(date +%Y%m%d-%H%M%S)"
  cp -p "$source" "$backup"
  other="$(store_lines | grep -v '^otpauth-migration://' || true)"
  STORE_DATA="$(printf '%s\n%s\n' "$other" "$expanded" | awk 'NF && !seen[$0]++')"
  save_store

  log "expanded migration blob: $(printf '%s\n' "$expanded" | wc -l | tr -d ' ') account(s). backup: $backup"
}
