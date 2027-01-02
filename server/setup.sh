#!/usr/bin/env bash
# Debian 12+ / Ubuntu 22.04+ / AlmaLinux 9 with systemd. Use --bootstrap only in the console of a new VM.
set -euo pipefail
export LC_ALL=C PATH=/usr/sbin:/usr/bin:/sbin:/bin
umask 077

fail() { printf '%s\n' "$*" >&2; exit 1; }
bootstrap=0
if [[ ${1:-} == --bootstrap ]]; then bootstrap=1; shift; fi
[[ $EUID == 0 && $# == 1 ]] || fail "sudo bash setup.sh [--bootstrap] /path/to/tunnel.pub"
[[ -f $1 && ! -L $1 && $(stat -c %s -- "$1") -le 4096 ]] || fail "Expected one Ed25519 public key file"
config=/etc/ssh/sshd_config
keys=/etc/ssh/mb-tunnel.keys
user=mb-tunnel
backup=

. /etc/os-release
case "$ID" in
    debian|ubuntu) service=ssh.service ;;
    almalinux)
        [[ ${VERSION_ID%%.*} == 9 ]] || fail "Expected AlmaLinux 9"
        service=sshd.service ;;
    *) fail "Unsupported distribution: $ID" ;;
esac
if (( bootstrap )); then
    # Only for an empty VM with inbound SSH already limited by its firewall.
    packages=()
    if [[ ! -x /usr/sbin/sshd ]]; then
        packages+=(openssh-server)
        if [[ $ID == almalinux ]]; then packages+=(openssh-clients); fi
    fi
    # Minimal AlmaLinux images can ship sshd without cmp.
    if ! command -v cmp >/dev/null; then packages+=(diffutils); fi
    if (( ${#packages[@]} )); then
        if [[ $ID == almalinux ]]; then
            dnf install -y "${packages[@]}"
        else
            apt-get update
            DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "${packages[@]}"
        fi
    fi
fi
command -v cmp >/dev/null || fail "Missing cmp. Install diffutils and retry"
if (( bootstrap )); then
    systemctl enable --now "$service"
fi
[[ -f $config && ! -L $config && -x /usr/sbin/nologin ]] || fail "Check the OpenSSH installation"
systemctl is-active --quiet "$service" || fail "Start $service first and verify admin access"
exec 9>/run/lock/minibrowser-ssh.lock
flock -n 9 || fail "Another installation is running"
work=$(mktemp -d /etc/ssh/.mb-setup.XXXXXXXX)
trap 'find "$work" -mindepth 1 -maxdepth 1 -type f -delete; rmdir "$work"' EXIT
# Strip comments and CRLF, never install options supplied in a key file.
awk '{sub(/\r$/, "")} NF {if (++n != 1 || $1 != "ssh-ed25519" || $2 !~ /^[A-Za-z0-9+\/=]+$/) exit 1; print $1, $2}
     END {if (n != 1) exit 1}' < "$1" > "$work/pub" || fail "Expected one ssh-ed25519 public key"
ssh-keygen -l -f "$work/pub" >/dev/null || fail "Invalid public key"
printf 'restrict,port-forwarding %s\n' "$(cat "$work/pub")" > "$work/keys"

# Ubuntu includes sshd_config.d near the top. Keep Match at EOF so it
# cannot put global settings below the Include inside a conditional block.
cat > "$work/policy" <<'POLICY'
# BEGIN minibrowser tunnel
Match User mb-tunnel
    AuthorizedKeysFile /etc/ssh/mb-tunnel.keys
    AuthorizedKeysCommand none
    TrustedUserCAKeys none
    AuthenticationMethods publickey
    PubkeyAuthentication yes
    PasswordAuthentication no
    KbdInteractiveAuthentication no
    AllowTcpForwarding local
    AllowStreamLocalForwarding no
    AllowAgentForwarding no
    X11Forwarding no
    PermitTTY no
    PermitTunnel no
    PermitUserRC no
    PermitOpen *:80 *:443
    MaxSessions 0
# END minibrowser tunnel
POLICY

sshd -t
cp -p "$config" "$work/candidate"
if grep -qFx '# BEGIN minibrowser tunnel' "$config"; then
    tail -n "$(wc -l < "$work/policy")" "$config" | cmp -s - "$work/policy" ||
        fail "Managed block changed. Review sshd_config before proceeding"
else
    if getent passwd "$user" >/dev/null || getent group "$user" >/dev/null || [[ -e $keys || -L $keys ]]; then
        fail "Existing user or key file. Refusing to take it over"
    fi
    printf '\n' >> "$work/candidate"
    cat "$work/policy" >> "$work/candidate"
fi
if getent passwd "$user" >/dev/null; then
    [[ $(getent passwd "$user" | cut -d: -f6-7) == /nonexistent:/usr/sbin/nologin ]] ||
        fail "Unexpected user settings"
fi
if [[ -e $keys || -L $keys ]]; then
    [[ -f $keys && ! -L $keys ]] && cmp -s "$keys" "$work/keys" ||
        fail "Refusing to overwrite a different key"
fi

sshd -t -f "$work/candidate"
sshd -T -f "$work/candidate" -C "user=$user,host=localhost,addr=127.0.0.1" > "$work/effective"
while read -r option value; do
    [[ $option == '#' || $option == Match ]] && continue
    grep -Fqix -- "$option $value" "$work/effective" ||
        fail "Existing SSH policy conflicts with $option"
done < "$work/policy"
grep -Fqix 'disableforwarding no' "$work/effective" || fail "Forwarding disabled"
grep -Fqix 'usepam yes' "$work/effective" || fail "Expected UsePAM yes"

awk '$1 == "pubkeyacceptedalgorithms" && ("," $2 ",") ~ /,ssh-ed25519,/ {ok=1} END {exit !ok}' "$work/effective" ||
    fail "SSH policy does not allow Ed25519 keys"

# Match the destination labels before atomic moves, including rollback.
if [[ -e /sys/fs/selinux/enforce ]]; then
    chcon --reference="$config" "$work/candidate"
    chcon "$(matchpathcon -n "$keys")" "$work/keys"
fi

cmp_status=0
cmp -s "$config" "$work/candidate" || cmp_status=$?
(( cmp_status <= 1 )) || fail "Cannot compare sshd_config with the proposed configuration"
if (( cmp_status == 1 )); then
    backup=$(mktemp /etc/ssh/sshd_config.before-minibrowser.XXXXXXXX)
    cp -a "$config" "$backup"
    printf 'Original config saved to %s\n' "$backup"
    mv -T "$work/candidate" "$config"
fi
if ! systemctl reload "$service"; then
    if [[ -n ${backup:-} ]]; then
        cp -a "$backup" "$work/original"
        mv -T "$work/original" "$config"
        systemctl reload "$service" || true
    fi
    fail "SSH reload failed. Check the original configuration"
fi
if ! getent passwd "$user" >/dev/null; then
    useradd --system --user-group --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin "$user"
fi
# Publish the key only after the restrictive policy has been loaded.
if [[ ! -e $keys ]]; then
    chmod 0644 "$work/keys"
    mv -T "$work/keys" "$keys"
fi
echo "Ready: mb-tunnel (key only, ssh -N -D, destinations TCP 80/443)"
