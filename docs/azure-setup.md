# Microsoft Azure setup: an app for the relay

**Your relay has to be v0.6.0 or newer.** An older one doesn't start with this in its config. [Update it first](update.md).

The relay can read the network rules in your subscriptions of Microsoft Azure. For example, ask your AI client:

- "Which rules in Azure let the internet in?"
- "Which public addresses do we have, and what stands in front of each of them?"
- "Can somebody on the internet reach 198.51.100.7 with remote desktop?" (not in v0.7.1 and older)
- "Review the firewall rules in Azure."
- "Which subscriptions can the relay see, and when does its certificate end?"

It doesn't read virtual machines, costs, storage or databases, and it doesn't say whether something in Azure works.

**Compare the first answers with the portal.** If something is different in yours, [please tell us](https://github.com/besfort-ai/besfort/issues).

**From Azure, the relay only reads: one request to sign in, everything else is GET.** The code allows no other request and only two hosts,
`login.microsoftonline.com` and `management.azure.com`. No setting changes them, so it works only with Microsoft's global
cloud, not with the ones for China or the US government.

**What the app may do is up to you.** The relay looks at the roles of its app in each subscription, and uses only those where all of
them can only read. [It can't see every right](#what-the-relay-cant-see), so give the app nothing but the role Reader.

## 1. The app and its key

The app is made in Microsoft Entra, like the one for [a directory](entra-setup.md). Do steps 1 to 3 there, with another name for the app
and the key, and then come back:

1. [Register the app](entra-setup.md#1-the-app), for example as `Besfort relay Azure`.
2. [Make the key](entra-setup.md#2-the-key) with `besfort entra-key azure`. It is the same command for both.
3. [Upload the certificate](entra-setup.md#3-the-certificate-in-microsofts-portal), the file `entra-azure.cer`.

**Take an app of its own.** The one for Entra may read all users of the directory. With two apps, each key opens only one of the two.
This app needs no API permission. Microsoft's portal gives it `User.Read` by itself, and you can take that out: the relay doesn't need it.

## 2. The role Reader

Do this for each subscription that the relay should see. You need the right to give roles there, for example as User Access
Administrator. Microsoft has [the same steps with pictures](https://learn.microsoft.com/en-us/azure/role-based-access-control/role-assignments-portal).

1. In the [Azure portal](https://portal.azure.com), search for **Subscriptions** and choose the subscription. Do you have several
   accounts? Then look at the name of the directory at the top right first.
2. Choose **Access control (IAM)** > **Add** > **Add role assignment**.
3. On the tab **Role**, take **Reader** under **Job function roles**.
4. On the tab **Members**, take **User, group, or service principal**, then **Select members**. Search for the name of the app, and
   choose it.
5. Is there a tab **Assignment type**? Take **Active** and **Permanent**.
6. Choose **Review + assign**. Wait about ten minutes: a new role doesn't count at once.

The app can also have the role through a group. For more than one subscription, give the role in each of them.

Reader lets the app read far more than the relay asks for: the settings of nearly everything in the subscription. So keep the
key as safe as the password of a person with this role.

**Not Contributor, not Owner.** When the app has any other role in a subscription, also one that you made yourself, the relay doesn't use
that subscription and says why.

## 3. The relay

`besfort init` makes the config file, if there is none yet, and says where it is. The service has a config of its own. So for the
service, run this and the check below with `sudo` on Linux, and on Windows in a terminal that you opened with **Run as administrator**.
The example in the config is a FortiGate: if you have none, take the whole `fortigate` part out.

```json
{
  "azure": [
    {
      "name": "azure",
      "directory_id": "the Directory (tenant) ID of the app",
      "application_id": "the Application (client) ID of the app",
      "credential": "dpapi:entra-azure",
      "certificate_file": "entra-azure.cer"
    }
  ]
}
```

The settings are [the same as for Entra](entra-setup.md#5-the-relay). `credential` begins with `keychain:` on macOS, `dpapi:` on Windows and
`systemd:` on Linux. One entry is for all subscriptions of the directory in which the app has the role.

With `"hide_users_and_public_addresses": true`, e-mail addresses and public IP addresses get a text such as `public-abc-1` instead, also in
rules. Names of rules, groups and subscriptions still go out, and so do the IDs of the subscriptions.

On Linux, the service also needs its line `LoadCredentialEncrypted=entra-azure`, and
[systemd starts the check](connect.md#linux). On the other systems:

```sh
besfort check
```

**Is a relay running already?** It reads the config only when it starts. So start it again after a change, or the AI client that starts it.

The relay's computer has to reach `login.microsoftonline.com` and `management.azure.com` at TCP port 443, directly and without a proxy.

## 4. What the check says

`azure: ok, signed in to Microsoft Azure, subscriptions that the relay may use: 2 of 3, the certificate of the relay ends on
2028-12-26` means that it works. A line below it names each subscription that the relay doesn't use, with the reason.
**The number counts only what Azure names to the relay.** A subscription in which the app has no role is missing here and in every
answer. The relay says so each time, from v0.6.1 on. Compare the number with the list in Azure's portal.

| Message | What to do |
|---|---|
| `there is no subscription that the relay may use` | The reason stands behind it. Mostly the app has no role yet: [step 2](#2-the-role-reader). Have you just given it? Wait a few minutes and ask again |
| `names no role that the app of the relay has there` | The same, for one subscription |
| `has roles there that the relay doesn't know as ones that only read` | Take the roles that the message names away from the app |
| `has the role Reader only for a part of this subscription` | The relay works, but sees only this part. For everything, give the role at the subscription |
| `doesn't say that the subscription belongs to the directory of this device` | It is one of another directory. The relay doesn't use it |

Everything about the key, the certificate, the clock and `AADSTS` stands in [the guide for Entra](entra-setup.md#6-what-the-check-says). It also
says [how to change the key](entra-setup.md#7-a-new-key), and what to do when somebody could have copied it.

## What the answers say

- **Rules:** those of the network security groups, with the default rules that Azure makes. The first rule that fits decides, the lowest
  number first.
- **Two groups:** the subnet and the network card can both have one. Then both have to allow the traffic. The answer says where each group hangs.
- **Public addresses:** what uses each of them, and which groups stand in front. For a load balancer or a gateway, the relay doesn't know what gets in.
- **Which rule decides** (not in v0.7.1 and older): ask for one address, another one and a port, such as "Can somebody on the internet reach 198.51.100.7 with remote desktop?"
  The relay goes through the groups on both ends, in Azure's order. It doesn't look at the firewall on the machine, or whether a route leads there.
- **The review:** [three checks](checks.md#microsoft-azure), for each group by itself. What the relay can't judge stands in the report with the reason.
  A finding that somebody accepted opens again when the rule lets other traffic through, or when its group hangs at other subnets or network cards. The relay
  doesn't see when another machine comes into one of these subnets or into an application security group,
  or when an earlier rule is gone that kept a part of the traffic out.
- **Service tags** such as `Internet` or `Storage` are lists that Microsoft keeps. The relay doesn't read what is in them.
- What the relay can't read as a whole is an error or named as missing, and not a shorter list. It sees only
  the subscriptions in which its app has a role: `get_device_status` lists them.

## What the relay can't see

- **Rules that come before these:** Azure Virtual Network Manager can have some, and they win. An Azure Firewall has rules of its own. The relay
  reads neither.
- **Some rights of its app:** roles that a service provider gave with Azure Lighthouse, access policies of a Key Vault, and admin roles in the
  directory. So look yourself that the app has none.
- **Subscriptions without a role for the app:** they are not in the list, and the relay can't tell that they are missing.
- More than 100 subscriptions for one app are an error.

All product names and trademarks belong to their owners. Besfort is independent and not affiliated with, endorsed by or sponsored by any company mentioned here.
