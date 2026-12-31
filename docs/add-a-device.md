# Add a device

A connector teaches the relay to read one kind of device. This page takes you from an empty
folder to a connector of your own that passes the safety checks. You need Go 1.27.5 or newer,
and no device.

## 1. Run the example

```sh
git clone https://github.com/besfort-ai/besfort
cd relay
go test -v ./connectors/example
```

You should see `PASS` for `secrets`, `audit` and `read-only`.

[example.go](../connectors/example/example.go) is a whole connector: it reads the ports and the
version of a made-up device. [example_test.go](../connectors/example/example_test.go) has the simulated
device and starts the checks.

## 2. Make it yours

Copy the folder and give it the name of your device, in lowercase. Here it is `acme`:

```sh
cp -r connectors/example connectors/acme
cd connectors/acme
mv example.go acme.go
mv example_test.go acme_test.go
```

In both files replace `example` by `acme`, and `"Example"` by what people call this kind of device.
Write the comment at the top of `acme.go` anew. Then `go test -v .` must pass again.

Now change it step by step:

- **The addresses it reads.** They stand in `ReadPaths` in the test. When something follows after a `?`, such as
  the number of a page, name it in `Query`: for `/api/ports?page=2` that is `Query: []string{"page"}`.
- **The tools.** The name of a tool says what it does, not whose device it is. Look in [tools.md](tools.md) whether
  the name is there already. You may use the same one when your tool answers the same question. Then it needs the
  argument `device`. Every argument that both tools have needs word for word the same text, or the relay doesn't start
  with both kinds.
- **What the simulated device answers.** It needs an answer for every address that you read, also for those that only
  `Check` in `Devices` reads. Those addresses must be the same each time, without the time of day in them.
  Use made-up answers in the form of the real ones. Real answers hold names,
  addresses and keys of a real network, so they don't belong in this repository.

## 3. What the checks want

`connectortest.Run` puts your connector and the simulated device behind the real relay and looks
at what the AI client, the audit file and the device see:

| Check | Your connector must |
|---|---|
| `secrets` | leave out passwords and keys, and never quote the device or its own credential in an error, also in `Check` of `Devices` |
| `audit` | ask the device for a tool only during its call, so that every request belongs to an audit line, and name the device with `sdk.Asks` before the first request |
| `large` | refuse an answer with more than 50,000 entries before it makes anything of them. `devicejson.Read` does that |
| `read-only` | send only `GET` requests, only to the addresses in `ReadPaths`, with nothing after the `?` that isn't in `Query`. The one exception is the sign-in that you name in `SignIn` |

They can't check everything. These points need tests of your own, and the example has one for each:

- **Secrets that look like a word:** the check plants texts that show what they are, such as a private key. It can't
  recognize `made-up-word` as a password. So put every secret field of your device into the simulated answers, and
  test that its value doesn't come out. In the example that is `reads_with`.
- **The address:** take nothing but `https://host[:port]`, and no empty credential. With `http://`
  the credential would go over the network unencrypted.
- **`Check` in `Devices`:** the relay calls it by itself, outside of a tool call, to see whether the
  device answers. So it has no audit line. The shared checks look that it only reads and gives away no
  secret. Test which addresses it reads, because they don't have to stand in `ReadPaths`.
- **What an answer means:** a missing or cut list is an error and never an empty list. "No rules" and
  "the rules didn't arrive" are not the same. A missing value is unknown, not "off" or 0.

Can an answer of your device be large, such as thousands of rules? `devicejson.Read` lets it wait for its turn
before it is decoded. The relay does that work for only two calls at a time, so that many devices at once need
less memory. A waiting call still keeps the text of its answer. When your device doesn't send JSON, call
`sdk.Room` yourself, when the answer is there and before you decode it.

Does your device give out its access only for a `POST`? Then name that one request in `SignIn`, with its address and its exact
content: `SignIn: connectortest.SignIn{Path: "/api/login", Body: "..."}`. The check then allows this `POST` and no other
one. Is a part of the content new each time, such as a signed text? Then give a function as `Matches` that looks at all of it. Is the password a part of the content? Then say so in an issue before you start, because `SignIn` doesn't fit there.
Let your HTTP transport refuse everything else, too, and test that. Give each token to `guard.OwnToken` before you use it,
so that no answer shows it. The [connector for Veeam](../connectors/veeam/client.go) does all of this.

The example has one device. One connector holds all devices of its kind, so when there can be
several, a tool takes the argument `device`. The
[connector for switches](../connectors/switches/connector.go) shows it in a few lines: a `Client` for each
device, and a `Connector` that finds the right one. `Devices` lists all of them for `list_devices`. Its `Kind` says there what the device is, such as `switch`. When the relay can see
when the certificate of the device ends, `Ends` in the device says it for `list_end_dates`. `Inside` says what
else runs out in the device, such as a license.
The shared checks know only one device. So test with two that a call reaches the one it names and
not the other, and that a wrong name is an error.

When your device doesn't speak HTTP, the check `large` doesn't look at it: count what arrives in your own code, and
test it. `Serve` in the simulation translates, as in the
[test of the Active Directory connector](../connectors/activedirectory/connector_test.go).
When it isn't read with `GET` requests, the `read-only` check needs a test of its own, too. Say so in
an issue before you start.

## 4. Add it to the program

Go back to the main folder of the repository first.

1. **The settings,** in `internal/config/config.go`: an entry for your device, its time limit, the place of its
   `ca_file` in `Read`, and its rules in `Mistakes`. The example knows only the fingerprint of a certificate. For a
   `ca_file`, give `New` one argument more and pass it on to `devicetls.Config`. The credential is a reference such as `env:ACME_TOKEN`, never the
   secret itself. A name belongs to one device of whatever kind, so compare it with those of the other kinds, too.
2. **The program,** in `cmd/besfort`: `loadDevices` reads the settings and builds the connectors. `cmdMCP` in
   `main.go` and the function that calls it in `connect.go` pass yours on to `mcpserver`. `cmdCheck` asks each device whether it
   answers, and counts the devices. `mistakes` finds wrong settings before that, so your device needs a place there too, in the
   order of `cmdCheck`.
3. **Tests for both:** a right and a wrong entry in `internal/config/config_test.go`, and `besfort check` with your
   simulated device in `cmd/besfort`, like `TestCheckReviewVerify`. Without them, nobody notices when the program
   doesn't know your device.
4. **For the people who use it:** your device in the [README](../README.md) under "What works today", your tools in
   [tools.md](tools.md), and a page that shows the entry for the config and the rights that the credential needs.

Then run `git add` for your new files, because the check of the words sees only files that git knows, and
`make fast`. It must pass. [CONTRIBUTING.md](../CONTRIBUTING.md) says how to send a pull request.
