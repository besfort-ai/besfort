# Microsoft Entra setup: an app for the relay

**Your relay has to be v0.5.0 or newer.** An older one doesn't start with this in its config. [Update it first](update.md).

The relay can read a directory of Microsoft Entra ID, the one behind Microsoft 365. For example, ask your AI client:

- "Which guests haven't accepted their invitation yet?"
- "Is the account of Anna disabled?"
- "Who is in the group VPN Users, also through other groups?"
- "Who has an admin role in Microsoft 365, and which of them are guests?"
- "Can the relay sign in to Microsoft Entra, and when does its certificate end?"

It doesn't say when somebody last signed in, or whether Microsoft 365 works.

**Simulated only.** We made the simulation from Microsoft's public guide. Nobody has tried the relay or the steps on this page
with a real directory. If something is different in yours, [please tell us](https://github.com/besfort-ai/relay/issues).

**The relay only reads: one request to sign in, everything else is GET.** It reads the users, the groups, the members of a
group, and who has an admin role. The code allows no other request and only two hosts, `login.microsoftonline.com` and `graph.microsoft.com`. No setting
changes them, so it works only with Microsoft's global cloud, not with the ones for China or the US government.

**What the app may do is up to you.** The relay looks at what Microsoft's token says about the rights of its app, and it doesn't use a directory
when it sees that the app may write. [It can't always see that](#what-the-relay-cant-see), so give the app no such right.

## 1. The app

Do this in the [Microsoft Entra admin center](https://entra.microsoft.com). Microsoft's guide asks for the role Application
Developer or a higher one, and has [the same steps with pictures](https://learn.microsoft.com/en-us/entra/identity-platform/quickstart-register-app).

1. Open **Entra ID** > **App registrations** and choose **New registration**.
2. Give it a name, such as `Besfort relay`. Under **Supported account types**, take **Single tenant only**. Then choose
   **Register**.
3. The page **Overview** opens. Copy the **Application (client) ID** and the **Directory (tenant) ID**. They are no
   secrets.

## 2. The key

On the computer with the relay:

| System | Command |
|---|---|
| macOS | `besfort entra-key office` |
| Windows | `besfort entra-key office`. For the relay's service, in a terminal opened with "Run as administrator" |
| Linux | `sudo /usr/local/bin/besfort entra-key office`. Only the [service](connect.md#linux) can use this key |

`office` is a name of your choice. The command makes a key with 3072 bits and a certificate that is good for 2 years. It needs
no connection.

- **The key** goes straight into the keychain, into a file that Windows encrypts, or into the credentials of systemd. You never
  see it, and there is nothing to copy.
- **The certificate** goes into the file `entra-office.cer` next to the config. The command says where that is. It is no
  secret.

The command never replaces a key or a file. When something goes wrong in the middle, it takes away what it made, or says what is
left.

**Not in a container:** nothing there encrypts a key, so the command refuses. It can't store one in OpenBao or Infisical
either, because the relay only reads there. With a key that you made yourself, the relay takes an RSA key with at least 2048
bits, in PKCS#8 form and base64, in one line.

## 3. The certificate in Microsoft's portal

Copy the file `entra-office.cer` to the computer with your browser, if that is another one. The folder can be closed: then copy it
with `sudo` on Linux, or as an Administrator on Windows. Leave the file next to the config, too.

1. Open **Entra ID** > **App registrations** and choose the app.
2. Choose **Certificates & secrets** > **Certificates** > **Upload certificate**, take the file, and choose **Add**.
3. The page then shows from when until when the certificate is good. Is the end more than one day away from
   the one that the command named? Then it is another file.

Don't make a client secret. The relay doesn't use one. Microsoft's guide advises a certificate from a known authority for
production. This one is signed by itself: what counts is that you uploaded it.

## 4. The permissions

To sign in, the app needs none. So give it only the ones for your questions:

| Question | Permission |
|---|---|
| Can the relay sign in, and when does its certificate end? | none |
| Users | `User.Read.All` |
| Groups | `GroupMember.Read.All` |
| Members of a group | `GroupMember.Read.All`, and `User.Read.All` for the names of the people |
| Who has an admin role | `RoleManagement.Read.Directory`, `User.Read.All` for the names of the people, and `GroupMember.Read.All` for the people who have a role through a group |

1. In the app, choose **API permissions** > **Add a permission** > **Microsoft Graph** > **Application permissions**.
2. Take the ones from the table, and choose **Add permissions**.
3. Choose **Grant admin consent**. That needs an administrator who may give consent for the whole directory. Without it, the
   permissions don't count.

They let the app read more than the relay asks for: `User.Read.All` is for whole profiles, also with phone numbers. For users and
members, the relay asks only for [the fields below](#what-the-answers-say). For admin roles it can't choose: Microsoft may send more
about each admin, such as phone numbers, and the relay throws that away.

Microsoft's portal gives a new app the permission `User.Read` by itself. The relay has no use for it. You can take it out under
**API permissions**.

The relay accepts only these four, all of them as **Application permissions** of Microsoft Graph, and shows which of them the
app has. All four only read:

- `User.Read.All`
- `GroupMember.Read.All`
- `RoleManagement.Read.Directory`
- `ServiceHealth.Read.All`

This version has no question for the last one, so leave it out. With any other permission in Microsoft's token, the relay
doesn't use the directory and says which one to take away. The same goes for an admin role that the token names. So don't use this app for anything else.

## 5. The relay

`besfort init` makes the config file, if there is none yet, and says where it is. The service has a config of its own. So for the
service, run this and the check below with `sudo` on Linux, and on Windows in a terminal that you opened with **Run as administrator**.
The example in the config is a FortiGate: if you have none, take the whole `fortigate` part out.

```json
{
  "entra": [
    {
      "name": "office",
      "directory_id": "the Directory (tenant) ID from step 1",
      "application_id": "the Application (client) ID from step 1",
      "credential": "dpapi:entra-office",
      "certificate_file": "entra-office.cer"
    }
  ]
}
```

| Setting | Value |
|---|---|
| `name` | a name of your choice, in lowercase. No other device in the config may have it |
| `directory_id`, `application_id` | the two IDs from step 1. A name such as `office.example` doesn't work |
| `credential` | where the key is: `keychain:entra-office` on macOS, `dpapi:entra-office` on Windows, `systemd:entra-office` on Linux |
| `certificate_file` | the file from step 2. A name without a folder counts from the folder of the config |
| `hide_users_and_public_addresses` | `true` [keeps the names of people in the relay](#keep-users-and-public-addresses-in-the-company). Without it: `false` |

On Linux, the service also needs its line `LoadCredentialEncrypted=entra-office`, and
[systemd starts the check](connect.md#linux). On the other systems:

```sh
besfort check
```

**Is a relay running already?** It reads the config only when it starts. So start it again after a change, or the AI client that starts it.

The relay's computer has to reach `login.microsoftonline.com` and `graph.microsoft.com` at TCP port 443, directly and without a proxy.

## 6. What the check says

`office: ok, signed in to Microsoft Entra ID, the certificate of the relay ends on 2028-12-26` means that Microsoft took the
certificate. A line below it says when the token names no permission, when the certificate ends within 30 days, or when the
clock of this computer is wrong.

| Message | What to do |
|---|---|
| `credential in ...: there is no secret under this name` | The name in `credential` is another one than the command named, or the key was made by another user of this computer. On Linux, the line in the service can be missing |
| `the certificate of the relay is not there` | Put the file back to where `certificate_file` says. If it is lost, make [a new key](#7-a-new-key) |
| `the certificate doesn't belong to the key` | `credential` and `certificate_file` come from two runs of the command. Take both from the same one |
| `the certificate of the relay expired` or `is not valid before` | Look at the clock of this computer first. Otherwise make [a new key](#7-a-new-key) |
| `The clock of the relay's computer is ... minutes` | Set the clock right. With a wrong one, Microsoft can refuse the sign-in |
| `AADSTS700027` | Microsoft doesn't take the certificate. Upload the right file as in [step 3](#3-the-certificate-in-microsofts-portal) |
| `AADSTS700016` or `AADSTS90002` | Compare the application ID and the directory ID |
| `AADSTS7000112` or `AADSTS53003` | Somebody switched the app off, or a rule of Conditional Access blocks it. The message says where to look |
| `more rights than the relay needs` | Take away from the app what the message names |
| `the relay can't reach` | Look at the firewall. The way to Microsoft has to be open without a proxy |

When Microsoft refuses the sign-in, a relay that runs tries it only once more by itself, after 5 minutes. After a repair, start it again.

The check only signs in. When a permission is missing, the question that needs it says which one: `HTTP 403`, and then the name of the
permission. A missing license can be the reason, too. A new permission counts from the next sign-in on, which is about an hour away
at the most.

## 7. A new key

**Could somebody have copied the key?** Then a new key is not enough. With a good key, somebody can
[add another one to the app](https://learn.microsoft.com/en-us/graph/api/application-addkey), and needs no permission for it. That one
still works when you delete yours. So delete the whole app in Microsoft's portal, and begin again with step 1, under another name in
step 2. Nobody can sign in as the old app any more. A token from before can stay good until it ends, usually for one to two hours.
Then delete the old file and the old key as in number 5 below.

**Does the certificate end soon?** Then make a new key. An app can have several certificates at the same time, so nothing stops in
between.

1. Make a new pair under another name: `besfort entra-key office-2`.
2. Upload `entra-office-2.cer` as in step 3. Leave the old one there.
3. Change `credential` and `certificate_file` in the config. On Linux, change the line of the service, too. Run
   `besfort check`, then start the relay again.
4. When the check says `ok` with the new date, delete the old certificate in Microsoft's portal.
   Is there one that you don't know? Then somebody else can have added it: do what stands above for a copied key.
5. Delete the old file `entra-office.cer`, and the old key:

| System | Command |
|---|---|
| macOS | `security delete-generic-password -s besfort -a entra-office` |
| Windows | delete `entra-office.dpapi` in `%LOCALAPPDATA%\Besfort\relay\secrets`, for the service in `%ProgramData%\Besfort\relay\secrets` |
| Linux | `sudo rm /etc/credstore.encrypted/entra-office` |

To move the relay to another computer, make a new key there. The old one can't be taken along.

## What the answers say

- **Users:** name, sign-in name, ID, enabled or not, member or guest, when the account came into this directory, the last change of the
  password, whether the office's own domain keeps it up to date now, and for guests whether they accepted the invitation. The relay doesn't ask for phone
  numbers, private addresses or job titles.
- **`created` is not the age of an account from your domain.** By Microsoft's guide, it is when the account first came to Entra. In the
  domain it can be much older.
- **The last sign-in is not there.** Microsoft gives it only with the permission `AuditLog.Read.All` and a license for Entra ID P1
  or P2. So nobody can tell from this list which account is unused.
- **Groups:** name, description, ID, the kind (security, Microsoft 365, mail), whether a group may have admin roles, whether a rule decides who is
  in it, whether it hides its members, and whether it comes from the domain. A description that may hold a password is left out.
- **Members of a group:** everybody, also through other groups, and `through` names the groups in between. The relay looks into at
  most 200 groups for one question.
- **Members can be behind.** A change of the last minutes may not show yet: somebody who was just added can be missing, and somebody
  who was just taken out can still be there. Microsoft's guide says so, and the answer does, too. The same goes for admins who have a role
  through a group.
- **Admin roles:** the role, whether Microsoft calls it privileged, and who has it: a person, a group or an app. Everybody in a group with
  a role is there, too, and `through` names the groups in between. One entry is one role of one of them, so the same person can
  be there several times.
- **A role for a part of the directory** says so, with the ID of that part, such as an administrative unit or one app. The relay doesn't
  know the name of the part.
- **Active or eligible:** `active` means that somebody has the role now. That can also be only for some hours or until a date, and the answer
  doesn't tell which. `eligible` means that somebody may switch it on for a time, with
  [Privileged Identity Management](https://learn.microsoft.com/en-us/entra/id-governance/privileged-identity-management/pim-configure). That
  needs a license. When Microsoft refuses this list, the answer says "not known", and not that there is nobody.
- **A search in the admins** leaves out the people of a group that it finds, unless their own name fits, and the answer says so. It can't find
  an entry without a readable name, and says how many there are. That can be any app, because the relay has no permission for their names. When you ask for one role, the
  answer also says how many entries it left out because the name of their role is not known.
- **Admins that are missing:** the answer says when the relay can't see who is in a group with a role. `members` is then "not known" for this group and for each one
  around it, and also when something of an unknown kind is in it, because that can be a new group. The people whom the relay can see are there all the same. It never shows who may switch on the membership in such a group, because that needs one more permission. Rights in Azure, roles that exist only inside a service such as Exchange,
  and apps that are powerful through their permissions are not in this list. We don't know whether the staff of a Microsoft partner is.
- **"not known" is not a no.** Microsoft sent no value or one that the relay doesn't know, and the answer counts how often. For groups that is
  normal: the example in Microsoft's guide has no value for admin roles and hidden members, too. A filter leaves out the accounts where the answer is not known, and says so.
- **Members without a name:** the app may not read the names of devices and contacts, so they are in the list with
  their kind and their ID.
- **Members that are missing:** some Microsoft 365 groups hide their members, and then an empty list proves nothing. And by Microsoft's guide, this list
  [leaves out apps](https://learn.microsoft.com/en-us/graph/known-issues). The answer says both.
- **Nobody found is no proof.** Microsoft shows new accounts and changes late.
- The relay reads up to 50,000 entries of a list and 32 MB for one question. More, or a page that is missing, is an error and not a shorter list.

### Keep users and public addresses in the company

With `"hide_users_and_public_addresses": true` for this directory in the config, the names and sign-in names of people get a text such
as `user-abc-1` or `mail-abc-1` instead, and descriptions of groups are left out. E-mail addresses and public IP addresses in other
texts get one, too. The people are then sorted by their ID, because the order would tell something about the names. The AI can ask
with such a text, but it finds nobody by a real name.

**Names of groups and of admin roles still go out,** also when somebody put the name of a person in one. So do the IDs of the accounts and the dates. The FortiGate guide says
[what such a text is and which ones can be missed](fortigate-setup.md#keep-users-and-public-addresses-in-the-company).

## What the relay can't see

- Microsoft says that only its own services should read the token, so its form can change on any day. When the relay can't read
  it, it goes on, and every answer about this directory says so.
- An app can have an admin role that the token doesn't name. Nobody has tried that with a real directory. So look in
  the portal yourself that the app has none.
- The relay looks at the rights with every new sign-in, about once an hour. A right that you add now can stay unseen for so long.
- Microsoft's guide says that an app [can get a token without any permission](https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-client-creds-grant-flow#controlling-tokens-without-the-roles-claim).
  Nobody has tried that with the relay and a real directory, and the portal can name its pages in another way than this guide.

Whoever has the key can sign in as this app, also without the relay, do all that the app may do, and add another key to the app.
So the rights of the app are what counts.

All product names and trademarks belong to their owners. Besfort is independent and not affiliated with, endorsed by or sponsored by any company mentioned here.
