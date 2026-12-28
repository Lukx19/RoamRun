# Optional login updater. No administrator or execution-policy change.
param([ValidateSet("Enable","Disable","Check","Login")][string]$Mode = "Check")
$ErrorActionPreference = 'Stop'
$app = Join-Path $env:LOCALAPPDATA 'RoamRun Worker'
$exe = Join-Path $app 'roamrunctl.exe'
$runner = Join-Path $app 'worker-update.ps1'
$shortcut = Join-Path ([Environment]::GetFolderPath('Startup')) 'RoamRun Worker.lnk'
function Test-WorkerSignature([byte[]]$Data,[byte[]]$Signature) {
    $rsa = [Security.Cryptography.RSACryptoServiceProvider]::new()
    $rsa.PersistKeyInCsp = $false
    try {
        $rsa.FromXmlString('<RSAKeyValue><Modulus>tP13dsBvjfYLkH8JqIBVeS+ZKnySR68Ihc0VZVNYnMuUNUQFVGlVk80EJabhkPHO+gXAQ3Ee5wG9NGTnvrEqqoIwHU6BXRXuVCPVNkuJXwc3VNNEzNuxXbOv5ltu66vRBrDly62n7Bg1E+ZRjNU4xaDtxeQ3hgdtxTOiR4dnBfP+vO2DzZuNet1UD3dSIeo5IlczpZZURp5DEmAzbK3Qa0+ycSVBM44/LmqdHOrQbcao2fxc3HklHDH7HHoX2I4CV5whYqwAQj7zNBPes0A3/sqYgsA40YHVJvYw9ncTZMwuATDtWfHNBNrLzoY9TLD0N8baGMtdH+tW/rYqH8hyAB8Pnxnr6Fif3zgZhnJ0eK2GBefb+LAVBQNpVE0q64ejpxHUnwCILY/kyqYbg7Gc0EduUGrfPmBXZEwNdBocan8d3Dz70JweaFGnR2l0AghV8eA7bUCmC+YMA3qiNCfRPhLy0HACYcNacWX1Ys/zs3xpGdsUWuSUcrBcWYdmX3ad</Modulus><Exponent>AQAB</Exponent></RSAKeyValue>')
        $rsa.VerifyData($Data,'SHA256',$Signature)
    } finally { $rsa.Dispose() }
}
function Update-Worker {
    $origin = 'https://raw.githubusercontent.com/Lukx19/RoamRun/build/worker-channel/updates'
    $base = if ($Mode -eq 'Check') { [IO.Path]::GetTempPath() } else { $app }
    $dir = Join-Path $base ([Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $dir | Out-Null
    try {
        $file = Join-Path $dir 'catalog'
        $sig = Join-Path $dir 'signature'
        Invoke-WebRequest -UseBasicParsing -Uri "$origin/catalog.txt" -OutFile $file -TimeoutSec 10
        Invoke-WebRequest -UseBasicParsing -Uri "$origin/catalog.sig" -OutFile $sig -TimeoutSec 10
        $bytes = [IO.File]::ReadAllBytes($file)
        $signature = [Convert]::FromBase64String([IO.File]::ReadAllText($sig))
        if (!(Test-WorkerSignature $bytes $signature)) { throw 'Signature check failed' }
        $bytes[0] = $bytes[0] -bxor 1
        if (Test-WorkerSignature $bytes $signature) { throw 'Modified bytes accepted' }
        $line = Get-Content -LiteralPath $file | Where-Object { $_ -match ' windows-x64 ' } | Select-Object -First 1
        if ($line -notmatch '^([1-9][0-9]{0,8}) (v[0-9.]+-zt\.[0-9]+) windows-x64 ([a-f0-9]{64}) ([a-f0-9]{64})$') { throw 'Invalid release entry' }
        $seq = [int]$Matches[1]; $tag = $Matches[2]; $archiveHash = $Matches[3]; $exeHash = $Matches[4]
        $counter = Join-Path $app 'sequence'
        $old = if (Test-Path -LiteralPath $counter) { [int][IO.File]::ReadAllText($counter) } else { 2 }
        if ($Mode -eq 'Login' -and $seq -le $old) { return }
        $zip = Join-Path $dir 'worker.zip'
        Invoke-WebRequest -UseBasicParsing -Uri "https://github.com/Lukx19/RoamRun/releases/download/$tag/roamrunctl-zt-windows-x64.zip" -OutFile $zip -TimeoutSec 35
        if ((Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash -ne $archiveHash) { throw 'Archive digest mismatch' }
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        $archive = [IO.Compression.ZipFile]::OpenRead($zip)
        $new = Join-Path $dir 'new.exe'
        try {
            $entry = $archive.GetEntry('roamrunctl-zt-windows-x64/roamrunctl.exe')
            [IO.Compression.ZipFileExtensions]::ExtractToFile($entry,$new)
        } finally { $archive.Dispose() }
        if ((Get-FileHash -LiteralPath $new -Algorithm SHA256).Hash -ne $exeHash) { throw 'Executable digest mismatch' }
        if ($Mode -eq 'Check') { Write-Output "Verified $tag windows-x64"; return }
        [IO.File]::Replace($new,$exe,"$exe.previous")
        [IO.File]::WriteAllText($counter,[string]$seq)
    } finally { Remove-Item -LiteralPath $dir -Recurse -Force }
}
if ($Mode -eq 'Check') { Update-Worker; return }
if (!(Test-Path -LiteralPath $exe -PathType Leaf)) { throw 'Install the worker first.' }
if ($Mode -eq 'Login') {
    $existing = Get-Process -Name roamrunctl -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq $exe }
    if ($existing) { return }
    try { Update-Worker } catch { Write-Warning 'Update unavailable. Starting installed worker.' }
    Start-Process -FilePath $exe -ArgumentList 'worker','run' -WorkingDirectory $app -WindowStyle Minimized
    return
}
$link = (New-Object -ComObject WScript.Shell).CreateShortcut($shortcut)
$link.WorkingDirectory = $app
$link.WindowStyle = 7
if ($Mode -eq 'Enable') {
    Copy-Item -LiteralPath $PSCommandPath -Destination $runner -Force
    $link.TargetPath = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $link.Arguments = '-NoProfile -File "' + $runner + '" -Mode Login'
} else {
    $link.TargetPath = $exe
    $link.Arguments = 'worker run'
}
$link.Save()
Write-Output 'Changed for the next login only.'
