# Sign in with Google

**Simulated only.** This was tested with a simulated Google, never with the real one. The steps come
from Google's documentation.

**Read this before you start.** Besfort lets nobody in without proof of multi-factor authentication.
Google gives this proof only to an app that is [in production and verified by
Google](https://developers.google.com/identity/siwg/security-bundle). Without the proof every sign-in
with Google is refused.

For the verification [Google asks](https://support.google.com/cloud/answer/13464321) for:

- **A public home page** that says what the app does. A page with only a sign-in is not enough, and
  Besfort shows nothing else to visitors. So you need a page of your own, for example on your website.
- **A privacy policy** on the same domain, linked from that home page. It has to say how the app uses
  the data from Google: Besfort keeps the name, the mail address, the ID of the account and the domain
  of the organization.
- **Terms of service**, also with a link.
- **Proof that the domain is yours**, in the [Google Search Console](https://search.google.com/search-console),
  with a Google account that is owner or editor of the project.

Google's check often takes a few minutes, otherwise 2 to 3 business days.

**Only for your own organization?** Then you can try the user type "Internal" first. The project has to
belong to your organization at Google. Google [asks for no
verification](https://support.google.com/cloud/answer/15549049) there. But it gives the proof to verified
apps, and names no exception for an internal one. We have not tried it.

- In step 1 choose "Internal" instead of "External", and leave out the three links, the publishing status
  and "Verify Branding". Turn on "Authentication strength claims" all the same.
- If Besfort then says "Google did not say whether you used multi-factor authentication", check that
  setting and sign in again in a private window. If the message comes back, you probably need "External"
  and the verification.

## Who gets in

- Accounts of an organization with Google Workspace or Google Cloud that is on your list. Google
  itself says which organization an account belongs to. The end of the mail address does not count.
- Private Google accounts are refused, also with an address of your company.
- Google has to say that the last sign-in to Google in this browser used multi-factor
  authentication. It can have been a while ago. A passkey alone is probably refused, because Google
  then does not have to call it multi-factor authentication.
- Each Google organization has its own workspace. It is never joined with the workspace of a Microsoft
  directory, and somebody with both accounts is two people.

The first person of a workspace becomes Admin, everyone after that Viewer. An admin can change that on the
page "Users". A session ends after 8 hours.

## 1. Register the app at Google

In the [Google Cloud console](https://console.cloud.google.com/), under Google Auth Platform:

1. Create a project, or choose one. Under Branding, enter the name, the support address and the links to
   your home page, privacy policy and terms of service. The authorized domain is the main part of your
   address: `example.com` for a server at `besfort.example.com`. The three links need theirs too.
2. Audience: "External", and set the publishing status to **In production**.
3. Clients > Create client, type "Web application". Authorized redirect URI:
   `https://<your address>/auth/callback/google`. Copy the client ID and the client secret.
   Google takes no IP address here, and no name with an ending that only your own network knows.
4. Branding > **Verify Branding**. When Google is done, publish the branding there. The Verification
   Center shows the status and what is still missing.
5. Settings > Advanced Settings: turn on **Authentication strength claims**.

Besfort asks for `openid`, `profile` and `email` only.

Your people need 2-Step Verification in their Google account. An admin of Google Workspace can
[require it for everybody](https://support.google.com/a/answer/9176657).

## 2. Switch it on

Add three lines to `.env` in the folder `besfort/deploy`, each value in single quotes:

```sh
BESFORT_GOOGLE_CLIENT_ID='<client ID>'
BESFORT_GOOGLE_CLIENT_SECRET='<client secret>'
BESFORT_GOOGLE_DOMAINS='example.com'
```

`BESFORT_GOOGLE_DOMAINS` is the main domain of your Google organization. Separate several with commas.
`*` lets every Google organization in, each with its own workspace, and is only for a service that is
open to everyone. Take a domain off the list before you give it up, because whoever gets it next could
come into your workspace.

The workspace belongs to the main domain. If you change that domain at Google, your people can't sign
in until the new one is on the list, unless the list is `*`. Then they start in a new, empty workspace.

```sh
docker compose up -d
```

You should see a second button, "Sign in with Google". Without these settings there is no button.

## When it does not work

| The page says | What to do |
|---|---|
| Google did not say whether you used multi-factor authentication | Sign in again in a private window. If that does not help, the app is not verified, or "Authentication strength claims" is off |
| Google does not say that you signed in with multi-factor authentication | Turn on 2-Step Verification, then sign in to Google again in a private window |
| This is a private Google account | Use the account of your organization |
| Your organization may not sign in to Besfort | The domain is not in `BESFORT_GOOGLE_DOMAINS` |
| An error on Google's own page | The redirect URI at Google has to be exactly the one from step 1 |
