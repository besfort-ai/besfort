# Try it without a device

Start Besfort on your own computer, with a simulated firewall. You need no device, no server and no account.

**This is only for trying.** The firewall and its rules are made up. The sign-in here lets everybody in, with any name and
without a password. It answers only on your own computer, and it has to stay that way. So never put it on a server, never open its
ports to others, and [remove it](#6-remove-everything) when you are done. For your team and your real devices, follow [the real guide](setup.md).

## What you need

- **Docker with Compose.** On Windows and on a Mac, this is [Docker Desktop](https://docs.docker.com/desktop/). On Linux,
  [Docker Engine](https://docs.docker.com/engine/install/) is enough. Docker has to be running.
  Does Linux say `permission denied`? Then your account [may not use Docker yet](https://docs.docker.com/engine/install/linux-postinstall/).
- **[Git](https://git-scm.com/downloads)**
- **3 GB of free disk space** and an internet connection. It downloads about 500 MB.

Type the commands in a terminal, on Windows in PowerShell.

## 1. Start Besfort

```sh
git clone https://github.com/besfort-ai/besfort
cd besfort
docker compose up --build --detach --wait
```

The first start took a bit more than a minute on our test computer. With a slower connection it takes longer. At the end, two
lines say `Healthy`, and you can type again.

Does Besfort run already, because you followed the README? Then go on with step 2, and use a second terminal in step 3.
Its folder has to be named `besfort`, because the command in step 3 uses that name.

Does it say `address already in use` or `port is already allocated`? Then another program on your computer uses port 8080 or 5432.
Stop that program and run the last line again.

## 2. Sign in

Open http://localhost:8080 in your browser. Choose "Dev sign-in", then "Continue". You can leave the name and the email as they
are. The first person who signs in is the admin.

## 3. Start the firewall and the relay

The relay is the small program that reads your devices. Here it runs in a container, together with the simulated firewall.
Open the container in the same terminal:

```sh
docker run --rm -it --name besfort-try -e GOTOOLCHAIN=auto --network container:besfort-app-1 golang:1.27.5-trixie bash
```

The line now begins with `root@`. You are inside the container, so the next commands are the same on every system. This one gets
the relay and the simulated firewall and builds them. It took less than half a minute here:

```sh
go install github.com/besfort-ai/relay/cmd/besfort@latest github.com/besfort-ai/relay/cmd/mock-fortios@latest
```

Wait until you can type again. Then copy this whole block. It starts the firewall, writes the config of the relay, and checks
that the relay can read the firewall:

```sh
export FGT_KEY=only-for-trying MOCK_FORTIOS_TOKEN=only-for-trying
mock-fortios &
sleep 2
mkdir -p -m 700 /etc/besfort/relay /run/secrets
PIN=$(besfort fingerprint https://127.0.0.1:8443 | awk '/SHA-256:/ {print $2}')
cat > /etc/besfort/relay/config.json <<END
{
  "fortigate": [
    {
      "name": "fw1",
      "url": "https://127.0.0.1:8443",
      "vdom": "root",
      "credential": "env:FGT_KEY",
      "pin_sha256": "$PIN"
    }
  ]
}
END
besfort check
```

The line with `fw1` says `ok`. Under it is a note about the version of the firewall. That is fine here.

## 4. Connect the relay to Besfort

1. In the browser, open the page "Relay" and click "Connect a relay". It shows a line that ends with a long code.
2. Copy only the code. Type this in the container, with your code in place of `CODE`:

   ```sh
   besfort connect --key-in-file --name office http://localhost:8080 CODE
   ```

   The line on the page has no `--key-in-file`. A relay in a container needs it, because it has no safe place of the system for
   its key. The code works once and for 10 minutes. If it is too old, get a new one on the page.
3. Start the relay, and leave this terminal open:

   ```sh
   besfort run
   ```

It says `connected to the server`. The page "Relay" now shows "office" and "Connected".

## 5. Ask the first question

"What is wrong with the rules of this firewall?" needs no AI:

1. Open the page "Devices". It shows the firewall "fw1".
2. Click "Review this firewall". You get a list of findings. The first one is a rule that opens remote desktop to the whole internet.
   Each finding says why it matters and how to fix it.
3. Open the page "Audit trail". The newest line is your review: `review_firewall`, the device, your name, and "Allowed".

### Ask with your AI client

This part is optional. It needs an AI client on the same computer, for example
[Claude Code](https://code.claude.com/docs/en/setup), and an account for it. Open a second terminal:

```sh
claude mcp add --transport http besfort-try http://localhost:8080/mcp
claude mcp login besfort-try
```

Your browser opens. Check that it asks about Claude Code, and choose "Allow". Then start `claude` in the same folder and ask:

> Review fw1. What should I look at first, and why?

The call is in the audit trail too, now with the name of the AI client. The page "What can I ask?" has more examples. What the
firewall answers goes to the company that runs the AI model. Here it is all made up.

[Other AI clients](ai-clients.md) that run on this computer take the same address, `http://localhost:8080/mcp`. Claude on the
web can't reach it.

## 6. Remove everything

1. Did you connect Claude Code? In the folder where you added it:

   ```sh
   claude mcp remove besfort-try
   ```

2. In the terminal with the relay, press Ctrl and C. Then type `exit`. The container deletes itself, with the relay, the
   firewall and the key. Did you close that terminal already? Then the container should be gone too. To be sure, run
   `docker rm -f besfort-try`.
3. In the folder `besfort`, this deletes the server, its database and the downloaded images:

   ```sh
   docker compose down --volumes --rmi all
   docker image rm golang:1.27.5-trixie
   ```

4. Docker still keeps what it needed for building. This deletes it, also from other programs that you build on this computer.
   They still run, and only their next build takes longer. It asks first:

   ```sh
   docker builder prune --all
   ```

5. Delete the folder `besfort`.

## How it goes on

- **For your team:** [set up Besfort on a server](setup.md), with the sign-in from Microsoft.
- **Only for you, with a real device and without a server:** [start with the relay](https://github.com/besfort-ai/relay/blob/main/docs/start.md).

## What was tried

All steps on Linux with Docker Engine. With Claude Code, the sign-in and the connection were tried, and not an answer. Nobody has tried
this page on Windows or on a Mac yet. If a step doesn't work, please [open an issue](https://github.com/besfort-ai/besfort/issues).
