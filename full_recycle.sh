```bash
#!/bin/bash

if [ $# -lt 2 ]; then
    echo "Usage: $0 <container_name> <profile_name>"
    exit 1
fi

cd "$(dirname "$(readlink -f "$0")")" || exit 1   #so ./start_log.sh etc. always resolve

name="$1"
profile="$2"
mitmconf="cont_mitm.js"
honeyhost="johnscomputer"
sessionlimit=480
filler_dir="/root/honeyfiles/filler"
logroot="/root/data/logs"
stage="$logroot/MITM_data"        #where cont_mitm.js still writes
treatments=(control business credential logevidence)

push_dir() {
    tar -C "$2" -cf - . | lxc exec "$1" -- tar -xf - -C "/root" --no-same-owner
}

#Everything that happens when a session ends (also used on Ctrl+C)
end_session() {
    sleep 5
    screen -S "${name}_mitm" -X quit 2>/dev/null

    #wait for the MITM to release its port so the next cycle can bind it
    for i in {1..15}; do
        ss -Htl "( sport = :$port )" | grep -q . || break
        sleep 1
    done

    #move MITM output into the session dir
    mv "$stage/sessions" "$sessiondir/sessions/" 2>/dev/null
    mv "$stage/login_attempts" "$sessiondir/attempts.log" 2>/dev/null
    mv "$stage/logins" "$sessiondir/logins.log" 2>/dev/null

    echo "$reason" > "$sessiondir/leave_reason"
    ausearch -k "$baitkey" -ts "$auditstart" -i > "$sessiondir/audit.log" 2>/dev/null

    lxc delete "$name" --force
    auditctl -D -k "$baitkey" >/dev/null 2>&1

    pkill -9 -f "mitm/index.js $mitmconf" 2>/dev/null   # only does anything if it didn't exit
    #make sure the container is really gone before the next cycle
    while [ -d "/root/containers/$name" ]; do sleep 1; done
}

run_cycle() {
    #per-cycle setup: new treatment, new session dir
    number=$((RANDOM % 4))
    treatment="${treatments[$number]}"
    treatment_dir="/root/honeyfiles/$treatment"
    echo "Selected configuration $number: $treatment"

    sessiondir="$logroot/$(date +%Y%m%d_%H%M%S)_$name"
    mkdir -p "$sessiondir/sessions"
    echo "$treatment" > "$sessiondir/config"
    mitmlog="$sessiondir/container.log"
    reason="unknown"

    #clear staging so nothing from a previous cycle leaks in
    rm -rf "$stage"/sessions/* "$stage/login_attempts" "$stage/logins"

    if [ -d "/root/containers/$name" ]; then
        echo "$name exists"
        exit 1
    fi

    echo "Creating $name container with $profile as the profile name"
    lxc init ubuntu:20.04 "$name" -p "$profile" || { echo "lxc init failed"; sleep 10; return; }
    lxc config device override "$name" eth0 ipv4.address=172.20.0.2
    lxc start "$name"

    until lxc exec "$name" -- true 2>/dev/null; do sleep 1; done
    lxc exec "$name" -- cloud-init status --wait >/dev/null 2>&1

    #SSH setup
    lxc exec "$name" -- bash -c "rm -f /etc/ssh/sshd_config.d/*.conf"
    lxc file push /root/temp_sshd_config "$name"/etc/ssh/sshd_config
    lxc exec "$name" -- systemctl restart ssh

    #hide container name
    lxc exec "$name" -- hostnamectl set-hostname "$honeyhost"
    lxc exec "$name" -- sed -i "s/$name/$honeyhost/g" /etc/hosts

    #plant files
    lxc exec "$name" -- mkdir -p /root
    [ -d "$filler_dir" ] && push_dir "$name" "$filler_dir"
    [ -d "$treatment_dir" ] && push_dir "$name" "$treatment_dir"

    #open to attacker
    screen -dmS "${name}_mitm" bash -c "node /root/honeypots/MITM/mitm/index.js $mitmconf 2>&1 | tee -a $mitmlog"
    echo "$name started in $profile profile. Open to attacker!"

    #wait for attacker
    until grep -q "Attacker authenticated and is inside container" "$mitmlog"; do sleep 1; done
    start=$SECONDS
    port=$(grep -oP 'listenPort\s*:\s*\K[0-9]+' "/root/honeypots/MITM/config/$mitmconf")
    reason="Attacker closed the connection"
    while [ "$(ss -Htn state established "( sport = :$port )" | wc -l)" -gt 0 ]; do
        if [ $((SECONDS - start)) -ge "$sessionlimit" ]; then
            reason="Max session time reached"
            break
        fi
        sleep 1
    done

    end_session
    echo "attacker left/timed out, recycled container"
}

#Ctrl+C / kill: tear down cleanly and save what we have
trap 'reason="Script interrupted"; end_session; exit 0' INT TERM

while true; do
    run_cycle
    sleep 2
done
```
