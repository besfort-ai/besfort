# Tries the whole start with the files of a release and a made-up FortiGate on this computer:
# unpack, install, set up, store the key, check, review, remove.
# For Windows. For macOS and Linux there is scripts/try-start.sh.
#
#   go build -o C:\Temp\mock-fortios.exe .\cmd\mock-fortios
#   powershell -ExecutionPolicy Bypass -File scripts\try-start.ps1 besfort-v0.1.0-windows-amd64.zip C:\Temp\mock-fortios.exe
#
# Run it as Administrator. Only the installation needs that. For everything else the script makes
# a user without admin rights, and deletes that user at the end. It does not start if the relay is
# already on this computer, and it removes only what it made. If you close the window half way, the
# user besfort-try can stay. Delete it in the settings of Windows.
param(
    [Parameter(Mandatory)][string]$Archive,
    [Parameter(Mandatory)][string]$Mock,
    # The script calls itself with these two, as the user without admin rights.
    [ValidateSet('', 'setup', 'again')][string]$Part = '',
    [string]$Work = ''
)
$ErrorActionPreference = 'Stop'
$address = '127.0.0.1:8443'
$programs = 'C:\Program Files\Besfort'
$program = "$programs\besfort.exe"
$settings = "$env:ProgramData\Besfort"
$name = 'besfort-try'

function Test-Admin {
    $me = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
    $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

# Step runs the relay and shows what it says. The caller looks for the key in that.
function Step([string[]]$Words, [string]$Typed) {
    Write-Output '' "== besfort $($Words -join ' ')"
    $ErrorActionPreference = 'Continue' # what a program writes to stderr is not an error of the script
    if ($Typed) { $script:said = @($Typed | & $program @Words 2>&1 | ForEach-Object { "$_" }) }
    else { $script:said = @(& $program @Words 2>&1 | ForEach-Object { "$_" }) }
    $code = $LASTEXITCODE
    Write-Output $script:said
    if ($code -ne 0) { throw "it ended with code $code" }
}

# Test-Key looks for the key in a file, written as one byte or as two bytes for each letter.
function Test-Key([string]$Path) {
    $bytes = [IO.File]::ReadAllBytes($Path)
    foreach ($form in [Text.Encoding]::ASCII, [Text.Encoding]::Unicode) {
        if ([BitConverter]::ToString($bytes).Contains([BitConverter]::ToString($form.GetBytes($key)))) { return $true }
    }
    return $false
}

if ($Part) {
    # From here on this is the user without admin rights.
    if (Test-Admin) { throw 'this user has admin rights' }
    Write-Output "Signed in as $([Environment]::UserName), without admin rights."
    $key = [IO.File]::ReadAllText("$Work\key")
    # The config and the secrets of this user. The folder in ProgramData is for the service.
    $stored = Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'Besfort'
    $config = "$stored\relay\config.json"

    if ($Part -eq 'setup') {
        Step 'init'
        if (-not ($said -like "Wrote $config with a FortiGate*")) { throw "init did not name $config" }

        Step 'fingerprint', "https://$address"
        $pin = ($said -match '^SHA-256: ') -replace '^SHA-256:\s*', ''
        $real = [IO.File]::ReadAllText("$Work\pin")
        if (-not $pin -or "$pin" -ne $real) { throw 'the fingerprint is not the one of the made-up FortiGate' }

        # What a person changes in an editor: the address and the fingerprint.
        $text = [IO.File]::ReadAllText($config)
        $text = $text -replace '"url": ".*"', "`"url`": `"https://$address`"" -replace '"pin_sha256": ".*"', "`"pin_sha256`": `"$pin`""
        [IO.File]::WriteAllText($config, $text)

        Step 'secret', 'set', 'dpapi:fortigate-fw1' -Typed $key
    }

    Step 'check'
    if (-not ($said -like '  fw1: ok, *')) { throw 'check does not say ok' }

    if ($Part -eq 'setup') {
        Step 'review'
        if (-not ($said -match '^## \[(HIGH|MEDIUM|LOW)\] ')) { throw 'review lists no findings' }
        exit 0
    }

    if (-not (Test-Key "$Work\key")) { throw 'the search does not find the key where it is' }
    if (Test-Path "$settings\relay") { throw "a normal user made $settings\relay" }
    $files = @(Get-ChildItem $stored -Recurse -File -Force)
    if (-not $files) { throw "there are no files in $stored" }
    foreach ($file in $files) { if (Test-Key $file.FullName) { throw "the key can be read in $($file.FullName)" } }
    Remove-Item $stored -Recurse -Force
    Write-Output "Removed $stored"
    exit 0
}

if (-not (Test-Admin)) { throw 'run this as Administrator' }
foreach ($path in $programs, $settings) { if (Test-Path $path) { throw "$path is already there" } }
if (Get-LocalUser $name -ErrorAction SilentlyContinue) { throw "there is already a user $name" }
$Archive = (Resolve-Path $Archive).Path
$Mock = (Resolve-Path $Mock).Path
$Work = "$env:PUBLIC\besfort-try-$([guid]::NewGuid().ToString('N'))"
$server = $null

# AsUser starts this script as the user without admin rights, in a new sign-in each time.
function AsUser([string]$Next) {
    $words = "-NoProfile -ExecutionPolicy Bypass -File `"$Work\try-start.ps1`" -Archive none -Mock none -Part $Next -Work `"$Work`""
    $run = Start-Process powershell.exe $words -Credential $login -LoadUserProfile -WorkingDirectory $Work -Wait -PassThru `
        -RedirectStandardOutput "$Work\out.txt" -RedirectStandardError "$Work\err.txt"
    $text = [IO.File]::ReadAllText("$Work\out.txt") + [IO.File]::ReadAllText("$Work\err.txt")
    if ($text.Contains($key)) { throw 'the key is in the output' }
    Write-Output $text
    if ($run.ExitCode -ne 0) { throw "the part `"$Next`" ended with code $($run.ExitCode)" }
}

try {
    # The key and the password are made up here. Neither may be in any output.
    $key = [guid]::NewGuid().ToString('N') + [guid]::NewGuid().ToString('N')
    $password = ConvertTo-SecureString ([guid]::NewGuid().ToString('N') + 'aA1!') -AsPlainText -Force
    $login = New-Object Management.Automation.PSCredential ".\$name", $password

    # Closed for others from the first moment: only Administrators and Windows itself.
    $rights = New-Object Security.AccessControl.DirectorySecurity
    $rights.SetSecurityDescriptorSddlForm('D:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)')
    [IO.Directory]::CreateDirectory($Work, $rights) | Out-Null
    New-LocalUser $name -Password $password -Description 'Tries the start of the relay' | Out-Null
    Add-LocalGroupMember -SID S-1-5-32-545 -Member $name
    icacls $Work /grant "${name}:(OI)(CI)RX" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'the new user could not be let into the folder of this script' }
    [IO.File]::WriteAllText("$Work\key", $key)
    Copy-Item $PSCommandPath "$Work\try-start.ps1"

    Write-Output '== Unpack and install, as Administrator'
    Expand-Archive $Archive -DestinationPath $Work
    New-Item -ItemType Directory -Force $programs | Out-Null
    Copy-Item "$Work\$([IO.Path]::GetFileNameWithoutExtension($Archive))\besfort.exe" $programs
    Step '--version'

    $env:MOCK_FORTIOS_TOKEN = $key
    $server = Start-Process $Mock "-listen $address" -PassThru -WindowStyle Hidden -RedirectStandardOutput "$Work\mock.txt" -RedirectStandardError "$Work\mock-errors.txt"
    Remove-Item Env:MOCK_FORTIOS_TOKEN
    $pin = $null
    foreach ($i in 1..50) {
        Start-Sleep -Milliseconds 200
        $pin = Select-String -Path "$Work\mock.txt" -Pattern '^ *pin_sha256: (\S+)'
        if ($pin) { break }
    }
    if (-not $pin -or $server.HasExited) { throw 'the made-up FortiGate did not start' }
    [IO.File]::WriteAllText("$Work\pin", $pin.Matches[0].Groups[1].Value)

    AsUser setup
    Write-Output '' '== The same user signs in again: can the stored key still be read?'
    AsUser again

    Write-Output '' '== Remove the program'
    Remove-Item $programs -Recurse -Force
    foreach ($path in $program, "$settings\relay") { if (Test-Path $path) { throw "$path is still there" } }
}
finally {
    # None of this was there when the script began.
    if ($server -and -not $server.HasExited) { $server.Kill(); $server.WaitForExit() }
    foreach ($path in $programs, $settings, $Work) { if (Test-Path $path) { Remove-Item $path -Recurse -Force -ErrorAction Continue } }
    $left = @($programs, $settings, $Work | Where-Object { Test-Path $_ })
    $user = Get-LocalUser $name -ErrorAction SilentlyContinue
    if ($user) {
        # Windows needs a moment to close the folder of a user who has just signed out.
        foreach ($i in 1..15) {
            $home_ = Get-CimInstance Win32_UserProfile | Where-Object SID -EQ $user.SID.Value
            if (-not $home_) { break }
            $home_ | Remove-CimInstance -ErrorAction SilentlyContinue
            Start-Sleep -Seconds 1
        }
        if ($home_) { $left += $home_.LocalPath }
        Remove-LocalUser $name
    }
    foreach ($path in $left) { Write-Warning "Still there, please delete it: $path" }
}
if ($left) { throw 'something is left' }
Write-Output 'Nothing is left.' '' 'Everything worked, and the key was in no output.'
