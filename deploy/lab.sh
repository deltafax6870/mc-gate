#!/bin/sh
# Side-by-side local lab. Creates ONLY the mcgate-* containers/network and a
# firewall inside the broker's network namespace. Does not change host nftables.
set -eu
cd "$(dirname "$0")/.."
image=${MCGATE_IMAGE:-mcgate:lab}
runtime=${MCGATE_RUNTIME:-"$PWD/.local/runtime"}
case "$runtime" in /*) ;; *) echo 'MCGATE_RUNTIME must be absolute' >&2; exit 1;; esac
action=${1:-status}
stop() {
    for name in mcgate-authd mcgate-gated mcgate-backend mcgate-broker mcgate-home; do
        docker rm -f "$name" >/dev/null 2>&1 || true
    done
}
case "$action" in
build)
    docker build -f deploy/Dockerfile.runtime -t "$image" .
    ;;
up)
    : "${MCGATE_TLS_HOST:?Set the test endpoint hostname or LAN IP}"
    : "${MCGATE_BACKEND:?Set the existing private Minecraft host:port}"
    mkdir -p "$runtime/tls" "$runtime/registry" "$runtime/ipc" "$runtime/enrollments"
    chmod 0700 "$runtime"
    if [ ! -f "$runtime/tls/ca.pem" ]; then
        docker run --rm --user "$(id -u):$(id -g)" --cap-drop ALL --security-opt no-new-privileges \
            -v "$runtime/tls:/output" "$image" cert --out /output --host "$MCGATE_TLS_HOST"
    fi
    if [ ! -f "$runtime/registry/registry.json" ]; then printf '{"clients":[]}\n' > "$runtime/registry/registry.json"; fi
    # No secrets or machine identifiers enter source-controlled configuration.
    if [ -f "$runtime/server.json" ]; then chmod u+w "$runtime/server.json"; fi
    cat > "$runtime/server.json" <<'JSON'
{
  "server_id":"mcgate-lab",
  "auth_listen":"0.0.0.0:52767",
  "gate_listen":"0.0.0.0:52766",
  "backend":"10.77.0.2:52765",
  "auth_socket":"/ipc/auth.sock",
  "gate_socket":"/ipc/gate.sock",
  "registry":"/registry/registry.json",
  "certificate":"/tls/server.pem",
  "tls_key":"/tls/server.key",
  "gate_certificate":"/tls/gateway.pem",
  "gate_tls_key":"/tls/gateway.key",
  "auth_uid":10001,
  "gate_uid":10003,
  "lease_seconds":14400,
  "challenge_seconds":30,
  "max_connections":128
}
JSON
    for side in edge home; do
        if [ ! -f "$runtime/wg-$side.key" ]; then
            docker run --rm --cap-drop ALL --entrypoint wg "$image" genkey > "$runtime/wg-$side.key"
            docker run --rm -i --cap-drop ALL --entrypoint wg "$image" pubkey < "$runtime/wg-$side.key" > "$runtime/wg-$side.pub"
        fi
    done
    # These capabilities exist only in this one-shot initializer with the
    # private runtime directory mounted. Services get no CHOWN/DAC_OVERRIDE.
    docker run --rm --cap-drop ALL --cap-add CHOWN --cap-add FOWNER --cap-add DAC_OVERRIDE \
        -v "$runtime:/runtime" --entrypoint sh "$image" -ec '
        chown 0:10000 /runtime/ipc; chmod 0750 /runtime/ipc
        chown 0:0 /runtime/registry /runtime/registry/registry.json; chmod 0755 /runtime/registry; chmod 0600 /runtime/registry/registry.json
        chown 10001:10000 /runtime/tls/server.key; chmod 0400 /runtime/tls/server.key
        chown 10003:10000 /runtime/tls/gateway.key; chmod 0400 /runtime/tls/gateway.key
        chmod 0444 /runtime/tls/server.pem /runtime/tls/gateway.pem /runtime/tls/ca.pem /runtime/server.json
        chown 0:0 /runtime/wg-edge.key /runtime/wg-home.key; chmod 0600 /runtime/wg-edge.key /runtime/wg-home.key'
    stop
    docker network inspect mcgate-lab >/dev/null 2>&1 || docker network create mcgate-lab >/dev/null
    docker run -d --name mcgate-home --network mcgate-lab --read-only --cap-drop ALL \
        --security-opt no-new-privileges --pids-limit 32 --memory 32m --entrypoint sleep "$image" infinity >/dev/null
    docker run -d --name mcgate-broker --network mcgate-lab --user 0:10000 --read-only \
        --cap-drop ALL --cap-add NET_ADMIN --security-opt no-new-privileges --pids-limit 96 --memory 192m \
        -p "${MCGATE_BIND:-0.0.0.0}:52766:52766/tcp" -p "${MCGATE_BIND:-0.0.0.0}:52767:52767/tcp" \
        -v "$runtime/server.json:/config.json:ro" -v "$runtime/ipc:/ipc" -v "$runtime/registry:/registry:ro" \
        "$image" broker --config /config.json >/dev/null
    edgeip=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' mcgate-broker)
    homeip=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' mcgate-home)
    edgepub=$(cat "$runtime/wg-edge.pub"); homepub=$(cat "$runtime/wg-home.pub")
    for side in edge home; do
        donor=mcgate-broker; address=10.77.0.1/30; allowed=10.77.0.2/32; peer=$homepub; endpoint=$homeip
        if [ "$side" = home ]; then donor=mcgate-home; address=10.77.0.2/30; allowed=10.77.0.1/32; peer=$edgepub; endpoint=$edgeip; fi
        docker run --rm --network "container:$donor" --cap-drop ALL --cap-add NET_ADMIN \
            --security-opt no-new-privileges -v "$runtime/wg-$side.key:/key:ro" \
            -e ADDRESS="$address" -e ALLOWED="$allowed" -e PEER="$peer" -e ENDPOINT="$endpoint" \
            --entrypoint sh "$image" -ec '
            ip link add wg0 type wireguard
            wg set wg0 listen-port 51820 private-key /key peer "$PEER" allowed-ips "$ALLOWED" endpoint "$ENDPOINT:51820" persistent-keepalive 25
            ip address add "$ADDRESS" dev wg0
            ip link set wg0 mtu 1380 up' >/dev/null
    done
    docker run -d --name mcgate-backend --network container:mcgate-home --user 10004:10000 \
        --read-only --cap-drop ALL --security-opt no-new-privileges --pids-limit 96 --memory 96m \
        "$image" relay --listen 10.77.0.2:52765 --backend "$MCGATE_BACKEND" >/dev/null
    for service in authd gated; do
        uid=10001; if [ "$service" = gated ]; then uid=10003; fi
        # Key files are mounted only into authd, never into gated or broker.
        if [ "$service" = authd ]; then
            docker run -d --name mcgate-authd --network container:mcgate-broker --user "$uid:10000" \
                --read-only --cap-drop ALL --security-opt no-new-privileges --pids-limit 96 --memory 128m \
                -v "$runtime/server.json:/config.json:ro" -v "$runtime/ipc:/ipc:ro" \
                -v "$runtime/tls/server.pem:/tls/server.pem:ro" -v "$runtime/tls/server.key:/tls/server.key:ro" \
                "$image" authd --config /config.json >/dev/null
        else
            docker run -d --name mcgate-gated --network container:mcgate-broker --user "$uid:10000" \
                --read-only --cap-drop ALL --security-opt no-new-privileges --pids-limit 128 --memory 128m \
                -v "$runtime/server.json:/config.json:ro" -v "$runtime/ipc:/ipc:ro" \
                -v "$runtime/tls/gateway.pem:/tls/gateway.pem:ro" -v "$runtime/tls/gateway.key:/tls/gateway.key:ro" \
                "$image" gated --config /config.json >/dev/null
        fi
    done
    echo 'Local lab started. Auth TLS: 52767; gated game: 52766. Existing game listener unchanged.'
    ;;
enroll)
    : "${2:?Usage: lab.sh enroll PUBLIC_ENROLLMENT_JSON}"
    public=$(realpath "$2")
    docker run --rm --user 0:0 --cap-drop ALL --cap-add DAC_OVERRIDE --security-opt no-new-privileges \
        -v "$runtime/registry:/registry" -v "$public:/enrollment.json:ro" \
        "$image" enroll --registry /registry/registry.json --identity /enrollment.json
    ;;
revoke)
    : "${2:?Usage: lab.sh revoke CLIENT_ID}"
    docker run --rm --user 0:0 --cap-drop ALL --cap-add DAC_OVERRIDE --security-opt no-new-privileges \
        -v "$runtime/registry:/registry" "$image" revoke --registry /registry/registry.json --client-id "$2"
    ;;
status)
    docker ps --filter name=mcgate- --format '{{.Names}} {{.Status}}'
    docker logs --tail 8 mcgate-broker 2>&1
    ;;
down) stop ;;
*) echo 'Usage: lab.sh build|up|enroll FILE|revoke ID|status|down' >&2; exit 1 ;;
esac
