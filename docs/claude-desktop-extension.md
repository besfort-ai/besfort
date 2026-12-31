# The extension for Claude Desktop

One file for macOS and Windows. You enter the address and the key in a window and need no config file. A terminal is only
needed to check the download. It is for one FortiGate, without a Besfort server. With several FortiGates, take [the other way](claude-desktop.md).

The menus below come from
[Claude's help page](https://support.claude.com/en/articles/10949351-getting-started-with-local-mcp-servers-on-claude-desktop).
If something looks different for you, please [tell us](https://github.com/besfort-ai/besfort/issues).

## 1. On the FortiGate

Make a [read-only profile and a key](fortigate-setup.md#1-admin-profile). Only sections 1 and 2 of that page. The address
under Trusted Hosts is the one of this computer.

FortiOS shows the key only once. Skip the commands with `besfort secret set` on that page, and leave the window with the key
open until you have entered it in step 2.

## 2. Install the extension

1. Download the file that ends with `claude-desktop.mcpb` from the
   [releases](https://github.com/besfort-ai/besfort/releases).
2. [Check that it is the file we built](start.md#1-download). The program inside can read your firewall, and it has no
   signature that Claude Desktop, macOS or Windows would check.
3. In Claude Desktop, open Settings > Desktop app and choose "Manage" next to Extensions. Then "Advanced settings", and
   under "Extension Developer" choose "Install Extension…" and the file.
4. Enter the address of the FortiGate, as in the browser, and the key. Leave the fingerprint empty. Now you can close the
   window with the key.

## 3. The fingerprint

Ask Claude: "Review my firewall." The relay doesn't read anything yet and doesn't use the key. It only looks at which
certificate answers at that address, and Claude shows you its fingerprint.

[Compare it with the one on the FortiGate itself](fortigate-setup.md#3-certificate). Only when both are the same, enter
it in the settings of the extension: the way there is the same as above, up to "Manage". Then ask again.

This step makes sure that nobody in between gets the key.

## Good to know

- **The key** is in the Keychain on macOS and in the Credential Manager on Windows. Claude Desktop keeps it there and
  hands it to the relay at the start. The relay writes it nowhere.
- **The record of calls** is a file on this computer, [here](claude-desktop.md#where-things-are). It stays when you
  remove the extension. If you also use the relay without the extension, both write into the same file. To read it, take
  the program from the same release: `besfort audit FILE`, with the whole path of the record.
- **What leaves the computer:** the answers go to Claude as part of your chat.
  [What is taken out before](threat-model.md)
- **A new certificate** on the FortiGate: the relay stops and says so. [Find out why](fortigate-setup.md#certificate-changed)
  before you enter the new fingerprint. In that message and on that page the field is called `pin_sha256`.
- **A new key** for the FortiGate: [in which order](fortigate-setup.md#a-new-key), so that nothing gets blocked.
- **A new version** doesn't come by itself. Download the new file and install it in the same way.
- **In a company** an administrator can switch off extensions or allow only some of them. Then Claude Desktop
  shows a message.
- **Windows on ARM** starts the program for Intel.

## When it doesn't work

| What you see | What to do |
|---|---|
| Claude says that a setting is missing or wrong | Correct it in the settings of the extension. If nothing changes, quit Claude Desktop completely and open it again |
| `can't reach` | The computer has to be in the office or on your VPN. Check the address and the port |
| `HTTP 401` | The key is wrong, or the address of this computer is not under Trusted Hosts |
| A message says "restart the relay" | Quit Claude Desktop completely and open it again |
| A message names `besfort check` | You don't need it here. Ask Claude about the firewall instead |
| Claude doesn't know the firewall | Is the extension switched on? The log says why the relay stopped: `mcp-server-*.log` in `~/Library/Logs/Claude` on macOS and in `%LOCALAPPDATA%\Claude\logs` on Windows |

[More problems and answers](problems.md)

All product names and trademarks belong to their owners. Besfort is independent and not affiliated with, endorsed by or sponsored by any company mentioned here.
