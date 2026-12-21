#!/bin/sh
# Return only the ID of this checkout's exact capture sink, or "absent".
# A Podman error makes the caller stop before reusing or removing any container.
set -eu
name=$1 root=$2 image=$3 net=$4
shift 4
podman container exists "$name" || {
    rc=$?
    if [ "$rc" -eq 1 ]; then echo absent; exit 0; fi
    exit "$rc"
}
want_env="$(printf '%s\n' "$@" | sort | jq -R . | jq -sc .)"
inspect=$(podman container inspect "$name") || exit 1
printf '%s\n' "$inspect" | jq -er --arg root "$root" --arg image "$image" --arg net "$net" --argjson env "$want_env" '
    .[0] as $c
    | select(($c.Config.Labels["io.permesi.stack"] == "dev")
      and ($c.Config.Labels["io.permesi.dev-root"] == $root)
      and ($c.ImageName == $image)
      and (($c.Config.Env // [] | map(select(startswith("MP_"))) | sort) == $env)
      and (($c.NetworkSettings.Networks // {} | keys) == [$net])
      and (($c.Mounts // []) == [])
      # Older Podman repeats the executable in Args when there are no arguments.
      and ($c.Path == "/mailpit"
        and ($c.Args == [] or $c.Args == ["/mailpit"])
        and ($c.Config.Cmd == null or $c.Config.Cmd == []))
      and (($c.HostConfig.PortBindings // {} | with_entries(.value |= map([.HostIp, .HostPort])))
        == {"1025/tcp": [["127.0.0.1", "1025"]], "8025/tcp": [["127.0.0.1", "8025"]]})
    ) | $c.Id | select(type == "string" and test("^[a-f0-9]{64}$"))
' || {
    echo "Could not confirm ownership and capture configuration of $name." >&2
    exit 1
}
