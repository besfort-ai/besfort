# Active Directory setup: read-only account

The relay signs in to a domain controller with an ordinary account and reads over LDAPS.
It needs no admin rights and no software on the server.

No relay yet? Do steps 1 and 2 of [the start page](start.md) first. On Windows, type
the line with `Set-Alias` from step 2 in each new window, also in one that you open as administrator.

## 1. The account

On a domain controller, or a computer with the Active Directory module for PowerShell:

```powershell
New-ADUser -Name "besfort" -SamAccountName "besfort" -UserPrincipalName "besfort@example.lan" `
  -Description "Reads the directory for Besfort" -CannotChangePassword $true `
  -AccountPassword (Read-Host -AsSecureString "Password") -Enabled $true
```

- Use a long random password that is used nowhere else.
- Did PowerShell refuse the password? Then the account can be there already, but switched off. Give it another one with
  `Set-ADAccountPassword besfort -Reset`, and switch it on with `Enable-ADAccount besfort`.
- Leave the account in `Domain Users` only. **Never add it to an admin group.** An ordinary
  account can read users, groups and computers, unless somebody took that right away in your domain.
- Before the password expires, set a new one and store it as in step 3.

## 2. The certificate

LDAPS works as soon as the domain controller has a certificate for its name, for example
from Active Directory Certificate Services. The relay never connects without encryption
and never skips the check. Does `besfort check` or `besfort fingerprint` say that the connection broke off before it
was encrypted? Then look at the port first, LDAPS uses 636. If that is right, the domain
controller probably has no certificate for LDAPS yet.

There are two ways to say which certificate is the right one:

- **`ca_file`**, better for most: a PEM file with your own certificate authority. Use the
  full name of the domain controller in `url`, because the relay checks the name too. It
  keeps working when the certificate is renewed. Whoever can change this file decides which server
  the relay trusts, so put it next to the config. On Windows, copy it in a terminal opened with
  "Run as administrator" if the relay runs as a service. [Why](connect.md#3-look-move-disconnect).

  Every computer in the domain knows your authority. In PowerShell on one of them, find its line, put its
  thumbprint into the second command, and save the certificate in the form that the relay reads (Base-64):

  ```powershell
  Get-ChildItem Cert:\LocalMachine\Root | Format-Table Thumbprint, NotAfter, Subject
  Export-Certificate -Cert (Get-Item Cert:\LocalMachine\Root\THUMBPRINT) -FilePath company-ca.cer
  certutil -encode company-ca.cer company-ca.pem
  ```

  Take `company-ca.pem` along to the relay's computer. In step 3, it goes into the folder of the config.
- **`pin_sha256`**: the fingerprint of this one certificate. Get it with
  `besfort fingerprint ldaps://dc1.example.lan`, and compare it with the server itself. In PowerShell on the domain
  controller, as Administrator:

  ```powershell
  Get-ChildItem Cert:\LocalMachine\My | ForEach-Object {
    Export-Certificate -Cert $_ -FilePath "$env:TEMP\dc.cer" | Out-Null
    $_.Subject; (Get-FileHash "$env:TEMP\dc.cer" -Algorithm SHA256).Hash
  }
  ```

  Windows shows it without colons, which makes no difference. The "Thumbprint" that Windows shows is a different,
  shorter value. In the config, `"pin_sha256": "..."` takes the place of the line with `ca_file`. After a renewal the
  relay refuses to connect until you change the pin.

## 3. The relay

`besfort init` makes the config file, if there is none yet, and says where it is. Its example is a FortiGate: if you
have none, take the whole `fortigate` part out, and skip the next steps that `init` prints, because they are for a
FortiGate. Put the domain next to it, or without it:

```json
{
  "active_directory": [
    {
      "name": "office",
      "url": "ldaps://dc1.example.lan",
      "user": "besfort@example.lan",
      "credential": "dpapi:ad-office",
      "ca_file": "company-ca.pem"
    }
  ]
}
```

`dpapi:` is for Windows. On macOS, write `"credential": "keychain:ad-office"`. For Linux, see below. On Windows and macOS, and on Linux
to try it in a terminal, copy `company-ca.pem` into the folder of this config now.

Store the password on the relay machine, with the same words as in the config, then check:

```sh
besfort secret set dpapi:ad-office      # Windows, see below for the right terminal
besfort secret set keychain:ad-office   # macOS
besfort check
```

**On Windows the terminal decides who can read the password.** When Claude Desktop or another program of yours starts
the relay, use a normal one. When the relay runs as a [service](connect.md), use one opened with "Run as administrator".
The [FortiGate guide](fortigate-setup.md#2-rest-api-admin) has the details.

**On Linux,** systemd keeps the password, and only a service can read it. So root makes the config there, too, in
`/etc/besfort/relay`. Write `"credential": "systemd:ad-office"` into it, and store the password:

```sh
sudo /usr/local/bin/besfort init
sudo /usr/local/bin/besfort secret set systemd:ad-office
```

With a `ca_file`, copy it there too, in the folder where it is. The service has to be able to read it:

```sh
sudo install -m 644 company-ca.pem /etc/besfort/relay/
```

`besfort check` on its own can't read the password then. One of these pages has the right command, so go on there:

- [Connect the relay to a server](connect.md#linux): write `ad-office` where the page has `LoadCredentialEncrypted=NAME`.
- [Use it from an AI client on the same computer](linux-ai-client.md), which then can't read the password: write `ad-office`
  where the page says `fortigate-fw1`.

**Only to try it in a terminal on Linux,** without root, write `"credential": "env:AD_PASSWORD"` and type the password there:

```sh
read -rs AD_PASSWORD && export AD_PASSWORD
besfort check
```

**Is a relay running already?** It reads the config only when it starts. So start it again after a change, or the AI client that starts it.

If your company keeps its secrets in [OpenBao](openbao.md) or [Infisical](infisical.md), the relay can read the
password from there.

`besfort check` also says on which day the relay stored the password, and from 180 days on it advises a new one. For
some stores it [doesn't know the day](fortigate-setup.md#2-rest-api-admin).

When the domain controller refuses the account, `besfort check` says why and what to do, for example that
its name or password is wrong, that the password has expired or that it is locked.
**Correct that before you run it again.** Each `besfort check` and each start of the relay is one more try, and a
domain locks an account after some wrong ones. A relay that already runs tries a refused account only once more.

**Do you change the password of the account?** Every AI client on a computer starts a relay of its own, and each relay tries
the old password once or twice. With several clients that can be enough to lock the account. So do it in this order:

1. On every computer that uses this account: close the AI clients, and stop the relay if it runs as a service.
2. Change the password in the directory, and store the new one in the same place on each of them, for
   example with `besfort secret set`.
3. Run `besfort check` on one of them. When it says `ok`, go on with the next, and start everything again.

## 4. Ask

Connect your AI client as in the [guide for AI clients](claude-desktop.md). Is the password in `AD_PASSWORD`? Then write
that name where the guide says `FGT_KEY`. If the relay is connected to a Besfort
server, the client [connects to the server](https://github.com/besfort-ai/besfort/blob/main/docs/ai-clients.md) instead.
Start with these:

- "Review our domain. What should we clean up first, and why?"
- "Who has the rights of an administrator in our domain, and through which groups?"
- "Which accounts have not been used for 90 days?"
- "Which computers run a Windows without free updates?"

**The answers name people:** their account, their name, often the department, and the last sign-in. What the assistant reads goes to the
company that runs its AI model, unless the model runs on your own computer. Decide first whether that is fine for you.

You can also have the review without any AI:

```sh
besfort review --device office > review.md
```

With `systemd:`, let systemd start it, like the check in step 3, with `review --device office` in place of `check`.

If it could not check something, the report starts with that, and the command ends with exit code 3.
[All checks](checks.md) are on a page of their own. The report names accounts and their weak points, so treat it like a
password list: keep it where only administrators can read it.

## What the relay reads

Names, descriptions, account state, sign-in and password dates, groups with their members,
computers with their system, and the password rules of the domain. The list of attributes is
fixed in the code. Passwords, their hashes, BitLocker recovery keys and the passwords of local
administrators are not on it, so the relay doesn't ask for them, even if the account may read them.

It sends only sign-in, search and sign-out. Everything else is refused on the connection
itself, before it leaves the relay.

## Good to know

- `last_sign_in` can be too old, because domain controllers rarely tell each other about sign-ins. How much is a
  setting of the domain, `msDS-LogonTimeSyncInterval`. Without a value it is 14 days, and the answer says the number.
  The relay counts nobody as unused who may have signed in since then.
- **Is that setting 0 or more than 365, or can't the relay tell?** Then nobody can tell who is unused. The review says
  so, and a filter for unused accounts gives an error instead of a list.
- To tell a setting without a value from a hidden one, the relay looks at `ms-DS-MachineAccountQuota`, which has a value
  in every new domain. If somebody has cleared it, set `msDS-LogonTimeSyncInterval` to 14. That is what Windows does
  anyway, and then the relay sees it. If only `msDS-LogonTimeSyncInterval` is hidden from the relay's account, the
  relay says 14 days.
- After somebody made the setting smaller, or turned it on again after 0, a date stays as old as it was until the next
  sign-in. For that long, the relay can call somebody unused who isn't.
- The relay says "never signed in" only when the domain controller says so. Some domains hide sign-in dates from
  ordinary accounts, and a domain controller doesn't always know about sign-ins at another one. Then the answer has
  `sign_in_unknown` and says for how many accounts. Such an account may be in use every day.
  The same is true for a date in the future. Then the clock of the relay's computer is wrong now, or the clock of a
  domain controller was wrong once.
- A date can also be too new: a service can ask for a ticket in somebody's name, and Windows counts that as a sign-in.
- Lists hold what the relay's account may see. What the domain hides from it completely is missing without a word.
- `support_ended`, and `support_ends` in the last half year before it, are for Windows, Windows Server, and versions
  with long-term support (LTSB, LTSC). Windows 11 is judged by its version and edition: Enterprise and Education get
  updates a year longer than Pro. For a version that is newer than the relay, for an edition it doesn't know and for
  other systems it can't tell, and the answer says so. For Windows 10 it is always the date of its last version. Older
  versions of Windows 10 ended earlier.
- The list of accounts with rights over the domain looks at eleven groups of Windows, and the answer names them.
  Other groups can have far-reaching rights, too, such as DnsAdmins. When nobody is found in Domain Admins or
  Administrators, a note says that the relay may not see the members.
- Password rules for single groups (fine-grained password policies) are not read.
- A description that may hold a password is left out. The relay can miss one, so don't write passwords there. Every
  account of the domain can read them.
- It doesn't look for passwords in the names of accounts, groups and computers, or in display names. So no password belongs
  into a name.
- Service accounts that Windows manages itself (gMSA) are in no list of users or computers, only among the members
  of a group.
- One domain for each entry, and one entry for each account: a wrong password would count once
  for every entry, and the domain could lock the account. Members from other
  domains appear with their name or only with their id, and the relay doesn't look into groups from there.
- Tested with a simulated directory and with one real domain on Windows Server 2025.

All product names and trademarks belong to their owners. Besfort is independent and not affiliated with, endorsed by or sponsored by any company mentioned here.
