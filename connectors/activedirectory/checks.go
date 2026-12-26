// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package activedirectory

import "github.com/besfort-ai/relay/internal/checks"

const (
	docsFlags    = "https://learn.microsoft.com/en-us/troubleshoot/windows-server/active-directory/useraccountcontrol-manipulate-account-properties"
	docsAccounts = "https://learn.microsoft.com/en-us/defender-for-identity/security-posture-assessments/accounts"
	docsAdmins   = "https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/appendix-f--securing-domain-admins-groups-in-active-directory"
	docsLeast    = "https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/implementing-least-privilege-administrative-models"
	docsManaged  = "https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/group-managed-service-accounts/group-managed-service-accounts/group-managed-service-accounts-overview"
	docsRevert   = "https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/store-passwords-using-reversible-encryption"
	docsKrbtgt   = "https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/forest-recovery-guide/ad-forest-recovery-reset-the-krbtgt-password"
	docsSupport  = "https://learn.microsoft.com/en-us/lifecycle/products/"
	docsQuota    = "https://learn.microsoft.com/en-us/defender-for-identity/security-posture-assessments/identity-infrastructure"
	docsLength   = "https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/minimum-password-length"
	docsRecycle  = "https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/get-started/adac/active-directory-recycle-bin"
)

// The checks of the domain review. An ID never gets another meaning.
var (
	checkNeverExpires = &checks.Check{ID: "AD-001", Title: "A password never expires", Severity: checks.Low, Unless: "medium for an administrator", Docs: docsManaged,
		Reason:  "Whoever learns this password can use it for as long as nobody changes it by hand. Service accounts often have it, and their passwords are old and known to many.",
		Fix:     "For a service, use a group managed service account: Windows then changes the password by itself. For a person, turn the option off, or make sure of a second factor and change the password as soon as it may be known.",
		Example: "The account `svc-backup` has \"Password never expires\" ticked, and its password is from 2017.",
		Repair:  "Active Directory Users and Computers, the account's Properties, Account tab, Account options: \"Password never expires\". A group managed service account is made with PowerShell: `New-ADServiceAccount`.",
		Leave:   "For a person with a long password of their own and a second factor. Never for an administrator."}
	checkNoPassword = &checks.Check{ID: "AD-002", Title: "An account needs no password", Severity: checks.Medium, Unless: "high for an administrator", Docs: docsFlags,
		Reason:  "The password rules don't apply to this account. It can have an empty password, and nobody notices.",
		Fix:     "Set a password first, then turn the option off: Set-ADUser NAME -PasswordNotRequired $false.",
		Example: "The account `kiosk` has the option PASSWD_NOTREQD. Older programs that make accounts often leave it behind.",
		Repair:  "In PowerShell, because the Account tab doesn't show it: `Set-ADUser NAME -PasswordNotRequired $false`.",
		Leave:   "Never. It costs nothing to turn it off, once the account has a password."}
	checkReversible = &checks.Check{ID: "AD-003", Title: "Passwords are stored so that they can be turned back", Severity: checks.High, Docs: docsRevert,
		Reason:  "Whoever gets a copy of the directory, for example from a backup, can read these passwords as they are typed.",
		Fix:     "Turn off \"Store password using reversible encryption\", then change the password. Until then the old one stays stored that way.",
		Example: "The option is ticked for one account, or it is turned on in the password rules of the whole domain.",
		Repair:  "Active Directory Users and Computers, the account's Properties, Account tab, Account options: \"Store password using reversible encryption\". For the whole domain: Group Policy Management, Default Domain Policy, Password Policy.",
		Leave:   "Only as long as a program needs it that can't sign in any other way, such as an old dial-in with CHAP. Then give those people an account for nothing else."}
	checkNoPreauth = &checks.Check{ID: "AD-004", Title: "An account signs in without Kerberos pre-authentication", Severity: checks.Medium, Unless: "high for an administrator", Docs: docsFlags,
		Reason:  "Anybody on the network can ask for data that is encrypted with this password, and then guess the password on their own computer without being seen or locked out.",
		Fix:     "Turn off \"Do not require Kerberos preauthentication\" and set a long new password. If an old program needs the option, replace the program.",
		Example: "The account `svc-old` has \"Do not require Kerberos preauthentication\" ticked.",
		Repair:  "Active Directory Users and Computers, the account's Properties, Account tab, Account options: \"Do not require Kerberos preauthentication\".",
		Leave:   "Hardly ever. Only for an old program that can't do it, with a long random password and without any admin rights."}
	checkDES = &checks.Check{ID: "AD-005", Title: "An account may only use DES encryption", Severity: checks.Medium, Unless: "high for an administrator", Docs: docsFlags,
		Reason:  "DES was broken long ago. What it protects can be read, and new Windows versions refuse it.",
		Fix:     "Turn off \"Use only Kerberos DES encryption types for this account\", then change the password so that new keys are made.",
		Example: "The account `svc-unix` has the option for DES ticked, from a time when a Unix server needed it.",
		Repair:  "Active Directory Users and Computers, the account's Properties, Account tab, Account options: \"Use only Kerberos DES encryption types for this account\".",
		Leave:   "Never. What still needs DES should be replaced."}
	checkInactive = &checks.Check{ID: "AD-006", Title: "An account was not used for 90 days", Severity: checks.Low, Unless: "medium for an administrator", Docs: docsAccounts,
		Reason:  "Often the person has left. Nobody notices when somebody else uses the account.",
		Fix:     "Ask for each account whether somebody still needs it. If not, disable it, and delete it some weeks later.",
		Example: "Pat Example left in spring. The account is still enabled, and its last sign-in is from March.",
		Repair:  "Active Directory Users and Computers: right-click the account, Disable Account.",
		Leave:   "For somebody who is away for long, or for an account kept for emergencies that is locked away. Disable the first one until the person is back."}
	checkNeverUsed = &checks.Check{ID: "AD-007", Title: "An account is older than 30 days and was never used", Severity: checks.Low, Unless: "medium for an administrator", Docs: docsAccounts,
		Reason:  "It often still has its first password, which more than one person knows.",
		Fix:     "Ask who each account was made for. Disable it if nobody needs it, or give it a new password.",
		Example: "An account made in January for a trainee who never came. It is enabled, and nobody has ever signed in with it.",
		Repair:  "Active Directory Users and Computers: right-click the account, Disable Account or Reset Password.",
		Leave:   "For an account kept for emergencies, when its password is locked away and somebody checks it once a year. And for one that only stands for a service, such as a storage account of Azure: nobody ever signs in with it, and it is in use."}
	checkDescription = &checks.Check{ID: "AD-008", Title: "A description may hold a password", Severity: checks.Medium, Unless: "high for an administrator", Docs: docsAccounts,
		Reason:  "Every account of the domain can read descriptions. The relay looks for words such as \"password\" and for texts that look like one, so it can be wrong.",
		Fix:     "Look at each description in Active Directory Users and Computers. If one is a password, change the password first, then delete the text.",
		Example: "The description of `scanner` says `Password: Example-2019`.",
		Repair:  "Active Directory Users and Computers, the account's Properties, General tab, Description. Reset Password is in the menu of the right mouse button.",
		Leave:   "When you have looked and the text is no password."}
	checkManyAdmins = &checks.Check{ID: "AD-009", Title: "Domain Admins has more than five members", Severity: checks.Medium, Docs: docsAdmins,
		Reason:  "Each of them can do everything in the domain. One stolen password is enough.",
		Fix:     "Keep a few accounts that are used for nothing else. Give everybody else only the rights they need, for example for a part of the domain.",
		Example: "Domain Admins has nine enabled members, three of them through another group.",
		Repair:  "Active Directory Users and Computers, the group's Properties, Members tab. For smaller rights: right-click a part of the domain, Delegate Control.",
		Leave:   "In a large organization with many administrators, when each of them has an account of its own for this and uses another one for daily work."}
	checkDisabledAdmin = &checks.Check{ID: "AD-010", Title: "A disabled account is still in an admin group", Severity: checks.Low, Docs: docsLeast,
		Reason:  "Whoever enables it again, by mistake or on purpose, gets an administrator at once.",
		Fix:     "Take each disabled account out of the group.",
		Example: "A former colleague's account is disabled, and still a member of Domain Admins.",
		Repair:  "Active Directory Users and Computers, the account's Properties, Member Of tab: select the group, Remove.",
		Leave:   "For the built-in Administrator, when you disabled it on purpose: it can't leave the group Administrators."}
	checkOldAdmin = &checks.Check{ID: "AD-011", Title: "An administrator's password is older than a year", Severity: checks.Medium, Docs: docsLeast,
		Reason:  "The longer it stays the same, the more places and people may know it: old scripts, notes, former colleagues.",
		Fix:     "Change each such password, and look for scripts and services that still use an old one.",
		Example: "The password of `admin-pat` is 700 days old, and the account is in Domain Admins.",
		Repair:  "Active Directory Users and Computers: right-click the account, Reset Password.",
		Leave:   "For an account kept for emergencies, with a long random password that is locked away and was not used since."}
	checkAdminService = &checks.Check{ID: "AD-012", Title: "An administrator has a service name", Severity: checks.High, Docs: docsManaged,
		Reason:  "Every account of the domain can ask for data that is encrypted with the password of an account with a service name (SPN), and then guess the password without being seen or locked out. Here that would make somebody an administrator.",
		Fix:     "Run the service with an account of its own that has no admin rights, best a group managed service account, and remove the service name from the administrator.",
		Example: "The account that a SQL Server runs with has a service name and is in Domain Admins.",
		Repair:  "`setspn -L OLD` lists the service names. Give the service the new account. Then take the name from the old one with `setspn -D SPN OLD`, and at once give it to the new one with `setspn -S SPN NEW`. In between, Kerberos sign-ins to the service can fail.",
		Leave:   "Never."}
	checkKrbtgt = &checks.Check{ID: "AD-013", Title: "The password of krbtgt is older than 180 days", Severity: checks.Medium, Docs: docsKrbtgt,
		Reason:  "All sign-ins of the domain rest on this one password. Whoever once stole it can sign in as anybody until it is changed twice.",
		Fix:     "Change it. Wait until all domain controllers have it, and at least ten hours, or longer when a ticket in your domain is valid for longer. Then change it a second time. Follow Microsoft's guide.",
		Example: "The password of krbtgt is from the day the domain was made.",
		Repair:  "Active Directory Users and Computers: turn on View, Advanced Features, or krbtgt stays hidden. Then Users: right-click krbtgt, Reset Password. What you type there doesn't matter, Windows makes its own.",
		Leave:   "Never for long. But don't change it twice in a hurry: that breaks all sign-ins until people and services sign in again."}
	checkOldWindows = &checks.Check{ID: "AD-014", Title: "A computer runs a Windows without free updates, or soon without", Severity: checks.Medium, Unless: "high for a server that already gets none", Docs: docsSupport,
		Reason:  "New security holes in it stay open, and they are public. Microsoft sells updates for some versions for a while longer; the directory does not say who bought them.",
		Fix:     "Install a newer Windows, for Windows 11 its next version, or replace the computer. If an old one has to stay, keep it away from the rest of the network.",
		Example: "A file server that runs Windows Server 2012 R2, or one with a version whose free updates end within half a year.",
		Repair:  "On the computer itself. Settings > System > About shows its version.",
		Leave:   "When you buy Microsoft's longer updates for it, or when it can't be replaced, such as the computer of a machine, and it reaches nothing but that machine."}
	checkOldComputer = &checks.Check{ID: "AD-015", Title: "A computer was not used for 90 days", Severity: checks.Low, Docs: docsAccounts,
		Reason:  "It is probably gone, but its account still works. If it comes back, it misses months of updates.",
		Fix:     "Ask who has each computer. If nobody knows, disable its account, and delete it some weeks later. Before that, save its BitLocker recovery keys if the directory holds them, because they are deleted with it.",
		Example: "The account of a notebook that was last on the network in May.",
		Repair:  "Active Directory Users and Computers: right-click the computer, Disable Account.",
		Leave:   "For a computer that is used only now and then, such as one for training. Start it once a month, so that it gets its updates. And for an account that is no single computer, when you know what it is for. The review leaves out the names of clusters, storage accounts of Azure, AZUREADSSOACC and AzureADKerberos for the sign-in with Microsoft Entra ID, and accounts with a service name that never signed in, such as the one that several Exchange servers share."}
	checkDelegation = &checks.Check{ID: "AD-016", Title: "Trusted for delegation to every service", Severity: checks.High, Docs: docsAccounts,
		Reason:  "Whoever signs in there leaves a ticket that can be used in their name everywhere in the domain. Whoever controls this computer or account can become an administrator that way. Domain controllers need it and are left out.",
		Fix:     "On the Delegation tab, choose \"Trust this computer for delegation to specified services only\", or turn it off if nothing needs it. Mark admin accounts as \"sensitive and cannot be delegated\".",
		Example: "The account of a web server has \"Trust this computer for delegation to any service\" chosen.",
		Repair:  "Active Directory Users and Computers, Properties of the computer or account, Delegation tab.",
		Leave:   "Hardly ever. Some old programs need it. Then mark all admin accounts as \"sensitive and cannot be delegated\" first."}
	checkQuota = &checks.Check{ID: "AD-017", Title: "Everybody may add computers to the domain", Severity: checks.Medium, Docs: docsQuota,
		Reason:  "Every account can add computers nobody knows about and controls them. This is how Windows sets up a new domain.",
		Fix:     "Give the right to join computers to the people who do it, then set the attribute ms-DS-MachineAccountQuota of the domain to 0.",
		Example: "ms-DS-MachineAccountQuota is 10, as in every new domain.",
		Repair:  "In PowerShell: `Set-ADDomain DOMAIN -Replace @{\"ms-DS-MachineAccountQuota\"=\"0\"}`. First give the right to those who need it: right-click the folder for computers, Delegate Control.",
		Leave:   "When the policy \"Add workstations to domain\" on the domain controllers names only the people who do it; the relay can't see that. Or when everybody has to be able to join their own computer, and somebody looks at new computers regularly."}
	checkPasswordRules = &checks.Check{ID: "AD-018", Title: "The password rules of the domain are weak", Severity: checks.Medium, Unless: "high when passwords can be short and accounts are never locked", Docs: docsLength,
		Reason:  "Short passwords are guessed quickly. Without a lockout, somebody can try as many as they like.",
		Fix:     "In the Default Domain Policy, set a minimum length of at least 8, better 14, and lock accounts after about 10 wrong attempts. Microsoft names 8 and 10.",
		Example: "The minimum length is 7, or the number of wrong attempts before a lockout is 0.",
		Repair:  "Group Policy Management, Default Domain Policy, Edit: Computer Configuration > Policies > Windows Settings > Security Settings > Account Policies.",
		Leave:   "When rules of their own for groups are stricter and cover everybody. The review can't see them, so the finding stays."}
	checkRecycleBin = &checks.Check{ID: "AD-019", Title: "The recycle bin of Active Directory is off", Severity: checks.Low, Docs: docsRecycle,
		Reason:  "A user, group or whole department that somebody deletes by mistake comes back only from a backup.",
		Fix:     "Turn it on in the Active Directory Administrative Center. It can't be turned off again, and it takes more room. It doesn't bring back what was deleted before.",
		Example: "The domain is older than Windows Server 2008 R2, or nobody has ever turned the recycle bin on. It is off in every new domain.",
		Repair:  "Active Directory Administrative Center: select the domain, Enable Recycle Bin.",
		Leave:   "When a backup program can bring back single users and groups, and you have tried it."}
	checkCircle = &checks.Check{ID: "AD-020", Title: "Groups contain each other", Severity: checks.Low, Unless: "medium when an admin group is one of them", Docs: docsLeast,
		Reason:  "Everybody in one of these groups is in all of them. So nobody sees at a glance who has which rights, and one wrong member counts for all.",
		Fix:     "Decide which group should contain the other, and remove the membership in the other direction.",
		Example: "The group `Office` is in `Sales`, and `Sales` is in `Office`.",
		Repair:  "Active Directory Users and Computers, the group's Properties, Members and Member Of tabs.",
		Leave:   "When all these groups are meant to have the same members and the same rights. One group would do then."}
	checkEverybody = &checks.Check{ID: "AD-021", Title: "Everybody is in an admin group", Severity: checks.High, Docs: docsLeast,
		Reason:  "Windows has built-in identities that stand for many people at once, such as Everyone or Authenticated Users. In an admin group, one of them makes everybody with any account an administrator. The same is true for Domain Users, because every new user is in it. Domain Computers is no better: every user may add computers to a new domain. Domain Guests holds the Guest account, which has no password at first.",
		Fix:     "Take each such identity or group out of the admin group, and give the few people who need these rights accounts of their own for it.",
		Example: "Authenticated Users is in the group Administrators, because a program did not work without it.",
		Repair:  "Active Directory Users and Computers, the group's Properties, Members tab: select the identity or the group, Remove.",
		Leave:   "Never."}
)

// Checks are all checks of the domain review.
var Checks = checks.System{Name: "Active Directory", Note: "Ideas for these checks come from [Maester](https://github.com/maester365/maester) (MIT).", Checks: []*checks.Check{
	checkNeverExpires, checkNoPassword, checkReversible, checkNoPreauth, checkDES, checkInactive, checkNeverUsed, checkDescription,
	checkManyAdmins, checkDisabledAdmin, checkOldAdmin, checkAdminService, checkKrbtgt,
	checkOldWindows, checkOldComputer, checkDelegation, checkQuota, checkPasswordRules, checkRecycleBin, checkCircle, checkEverybody,
}, NotLookedAt: []string{
	"Passwords and service names of computers and managed service accounts in an admin group. Windows changes these passwords by itself, so AD-011 and AD-012 look only at users. AD-009 and AD-010 count them all.",
	"Service names and descriptions that the relay's account may not read. They look empty, so AD-008 and AD-012 find nothing there, and AD-015 can name an account that is no single computer. A group whose members it may not read looks empty, too.",
	"Rights on single accounts and groups, such as who may reset the password of an administrator. Somebody can be as powerful as an administrator that way without being in an admin group.",
	"Admin groups of your own, and DnsAdmins. The review knows eleven groups that Windows brings along, such as Domain Admins, Administrators and Backup Operators, with everybody who is in them through other groups.",
	"Whether a password is easy to guess, or known to others. The relay never sees passwords or their hashes.",
	"Service names of ordinary accounts. AD-012 looks at administrators only.",
	"Disabled accounts, except those in an admin group (AD-010).",
	"The passwords of read-only domain controllers, whose accounts are called krbtgt with a number. AD-013 looks at krbtgt itself.",
	"Password rules for single groups. Only administrators can read them.",
	"The certificate service of Windows and its templates.",
	"Other domains of the same forest, and trust between domains.",
	"Accounts in Microsoft Entra ID.",
	"Who signs in when and from where, and attacks that are going on.",
	"Backups of the domain controllers, and whether they pass changes on to each other.",
	"Delegation to certain services only, and delegation that is set on the target. AD-016 looks for delegation to every service.",
	"Updates that are missing on a Windows that still gets them. AD-014 knows the version only. It can't judge systems from other makers, or a Windows 11 that is newer than this relay.",
	"Group policies, except the password rules of the whole domain. That is also true for who may add computers to the domain.",
	"Whether passwords need different kinds of characters, and whether the limit for wrong ones is much too high. AD-018 finds short passwords, and domains without any limit.",
	"The local administrators of each computer, and whether their passwords are the same everywhere.",
	"Old ways to sign in and to share files, such as NTLM and SMB 1.",
}}
