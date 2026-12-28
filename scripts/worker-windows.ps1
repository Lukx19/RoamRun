# Run in the interactive user's PowerShell session, without elevation.
$ErrorActionPreference = 'Stop'
$app = Join-Path $env:LOCALAPPDATA 'RoamRun Worker'
$exe = Join-Path $app 'roamrunctl.exe'
$state = Join-Path $env:LOCALAPPDATA 'roamrunctl\worker'
$source = Join-Path $PSScriptRoot 'roamrunctl.exe'
$registration = Join-Path $state 'server.json'
$profileFile = Join-Path $PSScriptRoot 'roamrun.json'
if (!(Test-Path -LiteralPath $registration -PathType Leaf) -and !(Test-Path -LiteralPath $profileFile -PathType Leaf)) {
    throw "Download and extract your computer's private ZIP from the dashboard. Keep roamrun.json beside this launcher."
}
$startup = Join-Path ([Environment]::GetFolderPath('Startup')) 'RoamRun Worker.lnk'
foreach ($dir in @($app,$state)) {
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
    if ((Get-Item -LiteralPath $dir).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Unexpected installation directory.' }
    $me = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    icacls.exe $dir /inheritance:r /grant:r ("*"+$me+":(OI)(CI)F") | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Could not restrict worker permissions.' }
}
if (Test-Path -LiteralPath $exe) {
    Get-Process -Name roamrunctl -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq $exe } | ForEach-Object {
        throw 'Close the previous RoamRun Worker before updating.'
    }
}
Copy-Item -LiteralPath $source -Destination $exe -Force
if (!(Test-Path -LiteralPath $registration -PathType Leaf)) {
    & $exe worker code --profile $profileFile
    if ($LASTEXITCODE -ne 0) { throw 'Enrollment was not completed.' }
}
$link = (New-Object -ComObject WScript.Shell).CreateShortcut($startup)
$link.TargetPath = $exe
$link.Arguments = 'worker run'
$link.WorkingDirectory = $app
$link.WindowStyle = 7
$link.Save()
Start-Process -FilePath $exe -ArgumentList 'worker','run' -WorkingDirectory $app -WindowStyle Minimized
Write-Host 'Worker installed for this login. Check your dashboard.'
