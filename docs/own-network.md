# Besfort only in your own network

For a server that nobody can reach from the internet, with a name like `besfort.corp.example.com` or an address like
`192.168.1.20`. Everything stays encrypted with HTTPS. [The guide](setup.md) stays the same, step by step. This page says
what is different.

## What works and what doesn't

| | |
|---|---|
| Claude Code | It works in your network, also over a VPN |
| Goose and Open WebUI | They don't work, because they sign in only to a server with a public address |
| [Other AI clients](ai-clients.md) that run on the computer of a person | Codex and VS Code should work. Nobody has tried it at such an address. For the others we do not know it yet |
| Claude on the web, on the phone and in the chat of the desktop app | They can't reach the server, because they connect from the computers of Anthropic |
| The relay | It works, on each computer that can reach the server |
| Signing in with Microsoft | Its page opens in the browser, so each person needs the internet for it |
| Signing in with Google | The same, but [Google takes no IP address](https://developers.google.com/identity/protocols/oauth2/web-server#uri-validation) and no name with an ending that only you use, like `besfort.internal`. A name like `besfort.corp.example.com` is fine |

The server itself still has to reach the internet: for the download, for updates and for the sign-in. Does a firewall let
out only names that you allow? Then allow [these names](setup-other.md#out-only-through-a-proxy), without Let's Encrypt.
For the download, add `github.com`, `gcr.io` and, from [the list of Docker](https://docs.docker.com/desktop/setup/allow-list/),
those for "Authentication" and "Docker Pull/Push". With the
[ready-made image](setup-other.md#load-besfort-instead-of-building-it), it is `ghcr.io` and
`pkg-containers.githubusercontent.com` in place of `gcr.io`.

**Take a name if you can.** Every computer gets to trust the server for exactly this name or address. When it changes, all
of them have to do that again, and an IP address changes more easily. IPv6 addresses don't work, only names that lead to one.

## What is different in the guide

**What you need:** no open port from the internet, no public DNS record. Ports 80 and 443 have to be open from your
network. A name has to be in the DNS of your network and lead to the server.

**Step 1:** the redirect address has your own name or address too, like
`https://besfort.corp.example.com/auth/callback/microsoft`. Microsoft doesn't need to reach it. Only the browser goes there.

**Step 2:** do you have a certificate for this server from your company? Then put it into the folder first, see
[A certificate of your company](#a-certificate-of-your-company). Then run `./setup.sh` and answer the first question with
`network`. Without a certificate in the folder, it makes one, and says where the file `authority.pem` lies and which
fingerprint it has. Write the fingerprint down.

**After step 3:** [let each computer trust the server](#let-each-computer-trust-the-server), first your own. Then open the
address in the browser and go on with step 4.

**Step 5:** copy `authority.pem` to the computer of the relay. The page "Relay" gives you a line with a code. Write
`--ca-file authority.pem` into it:

```sh
besfort connect --ca-file authority.pem https://<your address> <code>
```

On Windows, the relay refuses a file that others could change. So copy it into the relay's own folder first, in PowerShell,
opened with "Run as administrator", in the folder where the file is now:

```powershell
Copy-Item authority.pem "$env:ProgramData\Besfort\relay\"
besfort connect --ca-file "$env:ProgramData\Besfort\relay\authority.pem" https://<your address> <code>
```

Don't move the file, and don't use Explorer for it. Both can make the relay refuse that whole folder. If the folder isn't
there yet, `besfort init` makes it.

The relay keeps a copy, so you can delete the file there afterwards. With a certificate that this computer trusts already,
it works without that.

**Step 6** stays as it is, on each computer that trusts the server.

Does Besfort run already, and should only your network reach it from now on? With another address, first add the new
redirect address to the app registration, as in step 1, or Microsoft refuses each sign-in. Write the new address into
`.env`, behind `BESFORT_ADDRESS=`. Run `./setup.sh --inside`, and then `docker compose up -d`. The relay and the AI
clients have to connect again when the address is another one. To go back, delete `:compose.inside.yaml` in the line `COMPOSE_FILE` in
`.env`, write the public address there and do the same without `--inside`.

Does it stand behind your own web server? Then it can stay so, and that web server has the certificate. Nothing on this
page is needed for it.

## Let each computer trust the server

This is for the certificate that `./setup.sh` made. With one of your company, your computers mostly trust it already.

They get the file `besfort/deploy/certificate/authority.pem`. It is no secret, but it has to be the right one: copy it
over a way that you trust, such as `scp`, and compare the fingerprint with the one that `./setup.sh` said. Never hand out
`server.key`. This shows the fingerprint of the copy:

- **Linux and macOS:** `openssl x509 -in authority.pem -noout -fingerprint -sha256`
- **Windows:** `certutil -dump authority.pem`, in the line `Cert Hash(sha256)`

What does a computer allow with it? Only this one server. The file is good for websites with exactly the name or address
that you typed, and with names below that name. The key that signed it is gone: `./setup.sh` deletes it at once, or the
next time you run it, if the server went off at that moment.

- **Somebody has only `authority.pem`:** they get nothing with it. There is no secret in the file.
- **Somebody steals the folder `certificate`, or takes over the server:** they can pretend to be this one server, but no
  other website. [What to do then](#after-a-theft).

**All computers of your company at once**

- **Group Policy:** Computer Configuration > Policies > Windows Settings > Security Settings > Public Key Policies >
  Trusted Root Certification Authorities. Right-click, Import, and choose the file.
  [Page of Microsoft](https://learn.microsoft.com/en-us/windows-server/identity/ad-cs/distribute-certificates-group-policy)
- **Intune:** a configuration profile of the type "Trusted certificate", for the store "Computer certificate store -
  Root". It wants the file in another form, which this makes on the server:
  `openssl x509 -in certificate/authority.pem -outform DER -out besfort.cer`.
  [Page of Microsoft](https://learn.microsoft.com/en-us/intune/intune-service/protect/certificates-trusted-root)

**One computer**

- **Windows,** in a terminal as Administrator:

  ```powershell
  certutil -addstore Root authority.pem
  ```

- **macOS:**

  ```sh
  sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain authority.pem
  ```

- **Ubuntu and Debian:**

  ```sh
  sudo cp authority.pem /usr/local/share/ca-certificates/besfort.crt
  sudo update-ca-certificates
  ```

  Browsers on Linux don't look there. Add the file in the settings of the browser, for example in Firefox under Settings >
  Privacy & Security > View Certificates > Authorities > Import.

Then start the browser and Claude Code again. Claude Code uses the certificates of the computer by itself. If yours
doesn't, for example an old one from npm, name the file before you start it, in the variable `NODE_EXTRA_CA_CERTS`.

**Is it right?** `https://<your address>/readyz` shows `ready` without a warning. After step 6,
`claude mcp list` says `Needs authentication` or `Connected` for Besfort.

**For how long?** Almost ten years. The certificate of the server itself changes about every two years, and nobody has to
do anything for it on their computer. An update of Besfort takes the next one in time. Without an update, this does it:

```sh
./setup.sh && docker compose up -d
```

`./healthy.sh` says when one is close to its end.

**Keep a copy of the folder `certificate`,** as safe as your copy of `.env`. It is in no backup of Besfort. When Besfort
moves to another server, put the folder into `besfort/deploy` there before you run `./setup.sh`. Without it, the setup
makes a new authority: every computer has to trust the new file, and the relay needs `besfort disconnect` and a new code.

## After a theft

**Did they get into the server, or take it away?** Then first do what stands in
[If somebody takes over the server](security.md#if-somebody-takes-over-the-server). It cuts off their way to your devices.
Set Besfort up new on a server that they can't get into, without the old folder `certificate` and with the new client
secret. Then go on with step 2 of the list below.

**Did they only get the folder `certificate`?** Then begin with step 1 of that list.

**Was the certificate one of your company?** Then ask your authority to revoke it, and put a new one with a new key into the
folder. Then do step 4 of the list: the computers and the relay need nothing new.

1. On the server, delete the folder `certificate` and run `./setup.sh && docker compose up -d`. Only then does the web
   server stop using the stolen one.
2. On each computer, [take the old file away](#take-the-trust-away-again), and let it trust the new one.
3. The relay needs `besfort disconnect`, the new `authority.pem` and a new code, as in step 5 above.
4. Whoever pretended to be the server may have sign-ins of people who used it meanwhile. An admin signs them out on the
   page "Users" and removes their AI clients on the page "AI clients". They connect again. For your own sign-ins: sign
   out, sign in again, and choose "Sign out everywhere else" on the page "Your sign-ins".

On a new server, do you restore a backup? Take one from before the theft, and do step 4 for everybody.

## Take the trust away again

For example after a theft, or when you [remove Besfort](remove.md). Do it before a computer gets a new file,
because the new one has the same name: `Besfort` and your address. With a very long address, the name ends after 64
characters.

- **Group Policy and Intune:** take the file out of the policy or the profile where you added it. Then look at one
  computer whether it is gone, in `certlm.msc` under Trusted Root Certification Authorities.
- **Windows,** in a terminal as Administrator:

  ```powershell
  certutil -delstore Root "Besfort <your address>"
  ```

- **macOS:**

  ```sh
  sudo security delete-certificate -t -c "Besfort <your address>" /Library/Keychains/System.keychain
  ```

- **Ubuntu and Debian:**

  ```sh
  sudo rm /usr/local/share/ca-certificates/besfort.crt
  sudo update-ca-certificates --fresh
  ```

- **Firefox, and browsers on Linux:** in the same place where you added it.

Did you name the file in `NODE_EXTRA_CA_CERTS`? Take that away too. Then start the browser and Claude Code again.

## A certificate of your company

In the folder `besfort/deploy`, make a folder `certificate` and put these files there, in the PEM format:

| File | What it is |
|---|---|
| `server.pem` | The certificate for the name or the address of the server. If there is another authority in between, its certificate stands below in the same file |
| `server.key` | The key for it, without a password |
| `authority.pem` | The certificate of your company's authority. Only needed when this server doesn't trust it already |

Then run `./setup.sh`. It checks that the certificate is for this address, that the key fits, that the date is right, and
that it leads to an authority that is known. It says what is wrong.

The key should belong to the account that runs `./setup.sh`. The web server runs as this account, so nobody else has to
read the key.

**When it runs out,** put the new files there and run:

```sh
./setup.sh && docker compose up -d
```

`./healthy.sh` begins to say so 30 days before.

## When it does not work

| You see | Why | What to do |
|---|---|---|
| The browser warns about the certificate | This computer doesn't trust the server | [Let it trust the server](#let-each-computer-trust-the-server), and start the browser again |
| `unable to verify the first certificate` in Claude Code | The same | The same, and start Claude Code again |
| `certificate signed by unknown authority` from the relay | The relay doesn't know the authority | Add `--ca-file authority.pem`, see step 5 above |
| `no alternative certificate subject name`, or a warning about the name | Somebody opened the server with another name or address than the one in `.env` | Use exactly that one |

## What was tried

On an Ubuntu server with nothing open from the internet, once with a name and once with an IP address: the setup, a relay
with a simulated firewall, Claude Code from `claude mcp add` to the answer, and the audit trail. A computer that didn't
trust the server got the errors above, and no answer. The sign-in was a simulated one that works like Microsoft's. A
certificate of an own authority with one in between, too. Chromium and Firefox on Linux, curl and Claude Code accepted the
certificate that the setup makes, and refused another name from the same authority.

Not tried: Windows and macOS with this certificate, also the commands there that take the trust away again, Group
Policy, Intune, the steps after a theft one after the other, and the sign-in with the real Microsoft at such an address.
If a step doesn't work, please [open an issue](https://github.com/besfort-ai/besfort/issues).
