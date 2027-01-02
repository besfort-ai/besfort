# Run the relay in a container

For a computer that runs its programs in Docker. The relay in it is connected to a Besfort server. You take the
ready image of a release, or build it yourself, which takes a minute. The image has only the relay and the certificate authorities
of the internet in it, no shell, and it never runs as root.

**Read this first: where the keys lie.** On Linux without a container, systemd encrypts the relay's keys. A container has no
such place. So the keys lie as plain files in a folder of the computer, and only the rights of that folder protect them.
Give nobody else access to this folder or to Docker on this computer. Two ways to have less in it:

- Do you have [OpenBao](openbao.md) or [Infisical](infisical.md)? Then keep the keys of your devices there. That is the better
  way. Only the relay's own key and the sign-in for the vault stay in the folder. Follow that page, with
  `"credential": "file:openbao"` or `"file:infisical"` in its part of the config and that secret in a file of this name in
  `/srv/besfort/keys`. A `ca_file` goes beside the config.
- Leave the folder out of your backups. You can make all of its keys anew.

## 1. Get the image

**Not in v0.12.0 and older:** each release has a ready image for Linux on Intel and ARM. It can come some minutes after the
release. Take the number of the [release](https://github.com/besfort-ai/besfort/releases/latest) that you want:

```sh
docker pull ghcr.io/besfort-ai/besfort:v0.13.0
docker tag ghcr.io/besfort-ai/besfort:v0.13.0 besfort-relay
```

The second line gives it the name that the commands on this page use. Before GitHub makes the image, it checks the SHA-256 of the
two Linux files of the release, and the proof that they were built from this repository.

**Or build it yourself,** also for an older release. Download the Linux file of the
[release](https://github.com/besfort-ai/besfort/releases) and check it, as in the [start guide](start.md#1-download). Then, in the
folder where you unpacked it:

```sh
curl -fO https://raw.githubusercontent.com/besfort-ai/besfort/main/container/Dockerfile
docker build -t besfort-relay FOLDER -f Dockerfile
```

`FOLDER` is the name of the file without `.tar.gz`.

## 2. The folders and the keys

As root. The relay runs as the user with the number 65532, which needs no name on your computer:

```sh
install -d -o 65532 -g 65532 -m 700 /srv/besfort /srv/besfort/config /srv/besfort/keys /srv/besfort/record
```

Does your Docker run without root rights ("rootless")? Then 65532 is another number on the computer, and these lines don't fit.
Make the folder `/srv/besfort` for your own user, and type this step in a container, where you are root, all but the line for the fingerprint:
`docker run --rm -it -v /srv/besfort:/srv/besfort debian:13 bash`.

Get the fingerprint of your FortiGate, and [create a key](fortigate-setup.md#2-rest-api-admin) on it. Under Trusted Hosts, enter
the address of this computer, not the one of the container:

```sh
docker run --rm besfort-relay fingerprint https://192.0.2.1
```

Write `/srv/besfort/config/config.json`, with your address and your fingerprint:

```json
{
  "audit_file": "/var/lib/besfort/audit.jsonl",
  "fortigate": [
    {
      "name": "fw1",
      "url": "https://192.0.2.1",
      "vdom": "root",
      "credential": "file:fortigate-fw1",
      "pin_sha256": "AA:BB:..."
    }
  ]
}
```

`file:fortigate-fw1` means the file `fortigate-fw1` in the folder of the keys. Put the key into it. It isn't shown while you
paste it:

```sh
read -rs KEY && printf %s "$KEY" > /srv/besfort/keys/fortigate-fw1; unset KEY
chown 65532:65532 /srv/besfort/config/* /srv/besfort/keys/*
chmod 600 /srv/besfort/config/* /srv/besfort/keys/*
```

## 3. Check and connect

These lines are long, so give the first part a name for this terminal:

```sh
relay() { docker run --rm --read-only --cap-drop ALL --security-opt no-new-privileges \
  -v /srv/besfort/config:/etc/besfort/relay -v /srv/besfort/keys:/run/secrets \
  -v /srv/besfort/record:/var/lib/besfort besfort-relay "$@"; }
relay check
```

When every device says `ok`, click "Connect a relay" on the page "Relay" of your server and take the code:

```sh
relay connect --name office --key-in-file https://besfort.example.com CODE
```

`--key-in-file` allows the relay to write its own key into the folder. Without it, `connect` says that this computer can't keep the
key. It also refuses when others on the computer can open the folder. In both cases the code stays good.

Does your server have a certificate from your own authority? Put its file into `/srv/besfort/config` and add
`--ca-file /etc/besfort/relay/ca.pem`.

## 4. Keep it running

Get [compose.yaml](../container/compose.yaml) into an empty folder, and start it from there. Now the config and the keys are only readable for the relay:

```sh
curl -fO https://raw.githubusercontent.com/besfort-ai/besfort/main/container/compose.yaml
docker compose up -d
docker compose exec besfort besfort --config /etc/besfort/relay/config.json status
```

It says `Connected since`. The messages of the relay are in `docker compose logs besfort`. After a change of the config or
a key, run `docker compose restart besfort`.

**A wrong secret for OpenBao or Infisical?** Docker starts the relay again and again, and the vault can lock it out after a
few tries. So run `docker compose down` first, correct the secret, and then start it again.

The record of all calls is `/srv/besfort/record/audit.jsonl`. Keep it, also when you take the container away. As root, with the
`relay` of step 3, `relay audit` shows the last calls.

### With Podman

The page works with Podman too, as root: write `podman` instead of `docker` in each command. For step 4 you also need Docker
Compose, which `podman compose` starts, and `systemctl enable --now podman.socket`. Two things are different:

- **After a restart of the computer** Podman starts containers only with a service of its own, and before Podman 5.8.2 only those
  with `restart: always`. So change `restart: unless-stopped` in `compose.yaml` to `restart: always`, which works with each
  version, and run `systemctl enable podman-restart`.
- **Fedora, Red Hat and others with SELinux** don't let a container into a folder that isn't marked for it. Podman marks it when
  `:Z` stands behind the folder, such as `/srv/besfort/record:/var/lib/besfort:Z`, or `:ro,Z` where `:ro` is.

## 5. Update, go back, remove

- **Update:** give the old image a second name with `docker tag besfort-relay besfort-relay:old`. Then get the new one as in step 1,
  try it with `relay check`, and run `docker compose up -d`.
- **Go back:** stop the relay with `docker compose down` and put the record aside, because an older version can take a newer
  file for changed:

  ```sh
  mv -n /srv/besfort/record/audit.jsonl "/srv/besfort/record/audit-$(date +%Y%m%d-%H%M%S).jsonl"
  docker tag besfort-relay:old besfort-relay
  docker compose up -d
  ```

- **Remove:** `docker compose down`, then `relay disconnect`. It deletes the relay's key. Disconnect the relay on the page "Relay" of the server too, and
  the key on each FortiGate. The rest is in `/srv/besfort`.

## Other ways to give it the keys

The relay reads its keys as files from `/run/secrets`, or from the folder in `BESFORT_SECRETS`. The secrets of Docker Swarm and
Kubernetes come in the same way. Give the file `besfort-relay`, the relay's own key, only to its user: it doesn't start when everybody can read
that one.

## Only look at the tools

To see which tools the relay has, without a device, a config or a key, build the image from the source. In a copy of this
repository:

```sh
docker build -t besfort-catalog .
docker run --rm -i --read-only besfort-catalog
```

It speaks MCP on its input and output, so an MCP client or a directory of MCP servers starts it. It runs `besfort mcp --catalog`:
the client gets the tools that read, for all kinds of devices, and each call answers that no device is configured. The tools for
changes, such as `prepare_change`, are not listed. Nothing is read from a device, and no file is written. This image is not for a
relay with devices.

## When a step doesn't work

Please [open an issue](https://github.com/besfort-ai/besfort/issues) and say which step it was.

All product names and trademarks belong to their owners. Besfort is independent and not affiliated with, endorsed by or sponsored by any company mentioned here.
