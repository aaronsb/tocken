#!/usr/bin/env bats
# Tests for the otp CLI. Every seed here is random and used only by the test.
# A software age key stands in for the YubiKey, so touch itself is not tested.
# Run: bats legacy/tests

setup() {
  export HOME="$BATS_TEST_TMPDIR/home" XDG_RUNTIME_DIR="$BATS_TEST_TMPDIR/run"
  export TMPDIR="$BATS_TEST_TMPDIR/tmp"
  export OTP_STORE="$BATS_TEST_TMPDIR/store/secrets.txt"
  mkdir -p "$HOME" "$XDG_RUNTIME_DIR" "$TMPDIR" "$(dirname "$OTP_STORE")"
  LEGACY="$(cd "$BATS_TEST_DIRNAME/.." && pwd)"
  OTP="$LEGACY/otp"
  SEED_A="$(seed)"; SEED_B="$(seed)"; SEED_C="$(seed)"
  printf 'otpauth://totp/TestA:alice?secret=%s&issuer=TestA\n' "$SEED_A" > "$OTP_STORE"
  printf 'otpauth://totp/TestB:bob?secret=%s&issuer=TestB\n' "$SEED_B" >> "$OTP_STORE"
  age-keygen -o "$BATS_TEST_TMPDIR/daily.key" 2>/dev/null
  age-keygen -o "$BATS_TEST_TMPDIR/backup.key" 2>/dev/null
}

seed() { head -c 20 /dev/urandom | base32 | tr -d '=\n'; }

lock() {
  "$OTP" config lock --identity "$BATS_TEST_TMPDIR/daily.key" \
    --backup-recipient "$(age-keygen -y "$BATS_TEST_TMPDIR/backup.key")"
}

lock_and_remove_plain() { lock; rm "$OTP_STORE"; }

# A phone export: one QR image holding a migration blob with account TestC.
phone_export_qr() {
  printf 'otpauth://totp/TestC:carol?secret=%s&issuer=TestC\n' "$SEED_C" \
    | python3 "$LEGACY/lib/migration_encode.py" | tr -d '\n' | qrencode -s 8 -o "$1"
}

no_seed_on_disk() {
  ! grep -rqaE "$SEED_A|$SEED_B|$SEED_C|otpauth" "$(dirname "$OTP_STORE")" "$TMPDIR" "$XDG_RUNTIME_DIR"
}

# The code can roll over between two calls, so accept the one before as well.
shows_code_for() {
  local now; now="$(date +%s)"
  [[ "$output" == *"$(oathtool --totp -b -N "@$now" "$1")"* ]] \
    || [[ "$output" == *"$(oathtool --totp -b -N "@$((now-30))" "$1")"* ]]
}

@test "plain store: otp with no command shows the codes" {
  run "$OTP"
  [ "$status" -eq 0 ]
  shows_code_for "$SEED_A"
  shows_code_for "$SEED_B"
}

@test "plain store: enrolling still writes plain text" {
  rm "$OTP_STORE"; phone_export_qr "$BATS_TEST_TMPDIR/q.png"
  run "$OTP" file "$BATS_TEST_TMPDIR/q.png"
  [ "$status" -eq 0 ]
  grep -q "$SEED_C" "$OTP_STORE"
  run grep -q migration "$OTP_STORE"; [ "$status" -eq 1 ]
  [ "$(stat -c %a "$OTP_STORE")" = 600 ]
}

@test "lock: keeps the plain store, and otp warns about it" {
  run lock
  [ "$status" -eq 0 ]
  [ -f "$OTP_STORE" ]
  run grep -qa "$SEED_A" "$OTP_STORE.age"; [ "$status" -eq 1 ]
  [ "$(stat -c %a "$OTP_STORE.age")" = 600 ]
  run "$OTP"
  shows_code_for "$SEED_A"
  [[ "$output" == *"plain-text copy"* ]]
}

@test "locked: shows the codes, and leaves no seed on disk" {
  lock_and_remove_plain
  run "$OTP"
  [ "$status" -eq 0 ]
  shows_code_for "$SEED_A"
  shows_code_for "$SEED_B"
  no_seed_on_disk
}

@test "locked: the backup key alone recovers every line" {
  cp "$OTP_STORE" "$BATS_TEST_TMPDIR/original"
  lock_and_remove_plain
  age -d -i "$BATS_TEST_TMPDIR/backup.key" "$OTP_STORE.age" | cmp - "$BATS_TEST_TMPDIR/original"
}

@test "locked: the wrong key fails and shows nothing" {
  lock_and_remove_plain
  age-keygen 2>/dev/null > "$BATS_TEST_TMPDIR/store/secrets.identity"
  run "$OTP"
  [ "$status" -ne 0 ]
  [[ "$output" == *"could not unlock"* ]]
  [[ "$output" != *"TestA"* ]]
}

@test "locked: webcam import of a phone export" {
  lock_and_remove_plain
  phone_export_qr "$BATS_TEST_TMPDIR/shot.png"
  # Stand-ins for the camera: mpv opens the control socket, and socat "takes"
  # the screenshot by copying the QR image to the path it is asked for.
  mkdir "$BATS_TEST_TMPDIR/bin"
  cat > "$BATS_TEST_TMPDIR/bin/mpv" <<'EOF'
#!/usr/bin/env python3
import socket, sys, time
path = [a.split("=", 1)[1] for a in sys.argv if a.startswith("--input-ipc-server=")][0]
s = socket.socket(socket.AF_UNIX); s.bind(path); s.listen(); time.sleep(20)
EOF
  cat > "$BATS_TEST_TMPDIR/bin/socat" <<EOF
#!/usr/bin/env bash
cp "$BATS_TEST_TMPDIR/shot.png" "\$(python3 -c 'import json,sys; print(json.load(sys.stdin)["command"][1])')"
EOF
  chmod +x "$BATS_TEST_TMPDIR/bin/"*
  PATH="$BATS_TEST_TMPDIR/bin:$PATH" run "$OTP" reload <<< $'\nq'
  [ "$status" -eq 0 ]
  [[ "$output" == *"expanded migration blob: 1 account(s)"* ]]
  rm "$BATS_TEST_TMPDIR/shot.png"
  no_seed_on_disk
  run "$OTP"
  shows_code_for "$SEED_A"
  shows_code_for "$SEED_C"
}

@test "locked: importing the same QR twice adds it once" {
  lock_and_remove_plain; phone_export_qr "$BATS_TEST_TMPDIR/q.png"
  "$OTP" file "$BATS_TEST_TMPDIR/q.png"
  "$OTP" file "$BATS_TEST_TMPDIR/q.png"
  [ "$(age -d -i "$BATS_TEST_TMPDIR/backup.key" "$OTP_STORE.age" | grep -c TestC)" -eq 1 ]
}

@test "locked: transfer builds a QR that imports back" {
  lock_and_remove_plain
  "$OTP" config transfer -o "$BATS_TEST_TMPDIR/out.png"
  blob="$(zbarimg --raw -q "$BATS_TEST_TMPDIR/out.png")"
  back="$(python3 "$LEGACY/lib/migration.py" <<< "$blob")"
  [[ "$back" == *"$SEED_A"* && "$back" == *"$SEED_B"* ]]
}

@test "locked: wipe removes the plain copies and keeps the locked store" {
  cp "$OTP_STORE" "$OTP_STORE.bak.1"
  lock
  # wipe looks for backups in OTP_HOME, so point a copy of the CLI at the store
  cp -r "$LEGACY/otp" "$LEGACY/lib" "$BATS_TEST_TMPDIR/store/"
  run "$BATS_TEST_TMPDIR/store/otp" config wipe --confirm-phrase "wipe 2 file(s) containing 4 secret(s)"
  [ "$status" -eq 0 ]
  [ ! -e "$OTP_STORE" ]
  [ ! -e "$OTP_STORE.bak.1" ]
  run "$OTP"
  shows_code_for "$SEED_A"
}

@test "lock: refuses to run twice, and mixing key types changes nothing" {
  age-keygen -pq=false -o "$BATS_TEST_TMPDIR/classic.key" 2>/dev/null
  run "$OTP" config lock --identity "$BATS_TEST_TMPDIR/daily.key" \
    --backup-recipient "$(age-keygen -y "$BATS_TEST_TMPDIR/classic.key")"
  [ "$status" -ne 0 ]
  [ ! -e "$OTP_STORE.age" ]
  grep -q "$SEED_A" "$OTP_STORE"
  lock
  run lock
  [ "$status" -ne 0 ]
  [[ "$output" == *"already locked"* ]]
}
