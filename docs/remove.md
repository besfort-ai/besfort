# Remove Besfort

This takes Besfort away for good: from the server, from the computers and from the sign-in service. Do you only want to
stop it for a while? Then run `docker compose down` in the folder `besfort/deploy`. `docker compose up -d` starts it
again, with everything except the records of calls that are older than 7 days by then.

**Do you still need the records of the calls?** Look at them now, on the page "Audit trail". They go away with the
database. A [backup](setup.md#back-up) helps only for a short time, because Besfort deletes records older than 7 days, also
right after a restore.

## 1. The AI clients

Each person takes Besfort out of their own client. For Claude Code, in the folder where they added it:

```sh
claude mcp remove besfort
```

In Claude on the web, on the desktop and on the phone, it is on the [connectors page](https://claude.ai/customize/connectors).
With Team or Enterprise, an owner added it for everybody and removes it for everybody, under Organization settings >
Connectors. In every other client, take it out where you [added it](ai-clients.md#steps-for-each-client). In Open WebUI, an
admin does this once.

Did somebody forget it? Then their client only shows an error. Their access ends together with the server.

## 2. The relay and the keys of your devices

On the computer of the relay, follow the part for its system: [Linux](https://github.com/besfort-ai/relay/blob/main/docs/connect.md#4-remove-it-from-linux),
[Windows](https://github.com/besfort-ai/relay/blob/main/docs/connect.md#5-remove-it-from-windows) or
[macOS](https://github.com/besfort-ai/relay/blob/main/docs/connect.md#6-remove-it-from-macos).

**Then delete the keys on the devices themselves,** such as the API admin on each FortiGate, and its admin profile. As long
as such a key is there, everybody who has a copy of it can use it.

## 3. The server

**This can't be undone.** It deletes the database, the certificate, the program and the backups on this server. Do you want
to keep a backup? Copy it to another place now. They are in the folder `besfort/deploy` and in `backups` there.

**Do you use [your own PostgreSQL](setup-other.md#your-own-postgresql)?** Then the database stays, with names, email
addresses and records. After the steps here, an administrator runs `DROP DATABASE besfort;`, `DROP ROLE besfort_app;` and
`DROP ROLE besfort;` there.

**Does something watch the server,** a monitoring tool or `./healthy.sh` every day? Switch that off first, or you get an
alarm.

In the folder `besfort/deploy`:

```sh
docker compose down --volumes --rmi all
docker image prune --all --filter label=com.docker.compose.project=besfort-server
docker builder prune --all
```

The second line takes images of Besfort from before your last updates. The third one deletes everything that Docker keeps
from building, also from other programs on this server. They still run, and only their next build takes longer. Both ask
first. Do you build other programs here? Then you can leave the third line out.

**Is everything gone?** These three should show nothing:

```sh
docker ps --all --quiet --filter label=com.docker.compose.project=besfort-server
docker volume ls --quiet --filter label=com.docker.compose.project=besfort-server
docker images --all --quiet --filter label=com.docker.compose.project=besfort-server
```

Otherwise look at the error above, correct it and run the first block again, before you go on. It needs the files that you
delete next.

**There was no error, but something is left?** Then it is from an earlier setup, for example from before you put Besfort
behind your own web server. Delete it with what the check shows: first `docker rm --force` and the ID for a container, then
`docker volume rm` and the name for a volume, then `docker rmi --force` and the ID for an image.

Then delete the folder `besfort`, with the settings, the passwords and all backups in it. Still in the folder
`besfort/deploy`:

```sh
cd -P ../.. && ls -d besfort/deploy && rm -rf besfort && echo "The folder is gone"
```

The last line should be `The folder is gone`. If it is not there:

- **`No such file or directory`:** you were in another folder, and nothing was deleted. Go to `besfort/deploy` and run it
  again. Is `besfort` a link to a folder with another name? Then delete that folder yourself.
- **`Permission denied`:** a part is still there, and it can be a backup. Let an administrator delete the rest.

Is `backups` a link to another disk? Then the backups are still there. Is `besfort` one? Then only the empty link stays.

Docker itself stays. If you installed it only for Besfort, Docker says how to remove it, for
[Ubuntu](https://docs.docker.com/engine/install/ubuntu/#uninstall-docker-engine) and for
[Debian](https://docs.docker.com/engine/install/debian/#uninstall-docker-engine).

## 4. The sign-in service

- **Microsoft:** in the [Microsoft Entra admin center](https://entra.microsoft.com/), under App registrations, open the one
  for Besfort and click "Delete". Its secret stops working with it. For 30 days it can be brought back under "Deleted
  applications". Did people of another organization sign in? Then an admin there can delete Besfort under Enterprise
  applications.
- **Google:** in the [Google Cloud console](https://console.cloud.google.com/), under Google Auth Platform > Clients, delete
  the client. For 30 days it can be brought back. Was the project only for Besfort? Then you can shut down all of it, under
  IAM & Admin > Settings. That takes everything in the project with it.

## 5. What is around it

- The monitoring that opens `/readyz`, and the line or timer that runs `./healthy.sh`
- The DNS record of the address
- Ports 80 and 443 in your firewall, and its exception for the address, if it opens encrypted connections
- Behind your own web server: the part for Besfort there, its certificate, and what renews that
- On a server for only your own network: each computer still trusts its authority.
  [Take that away](own-network.md#take-the-trust-away-again) too
- What you set for [a proxy](setup-other.md#out-only-through-a-proxy), if no other program on this server needs it: in
  `~/.profile`, in Docker's settings and in the proxy itself
- Copies of `.env` and of backups in other places, for example in your password manager or on a backup server
