# Compares AnvilZip with WinRAR and 7-Zip on this machine: speed, archive size, peak memory
# and behaviour on hostile archives. Everything is created in, and removed from, a temp folder.
#
#   cargo build --release -p anvilzip-cli --features rar
#   powershell -ExecutionPolicy Bypass -File benchmarks\bench.ps1 -OutDir results
[CmdletBinding()]
param(
    [string]$AnvilZip,
    [string]$SevenZip = 'C:\Program Files\7-Zip\7z.exe',
    [string]$WinRarDir = 'C:\Program Files\WinRAR',
    [string]$OutDir = (Join-Path (Get-Location) 'bench-results'),
    [int]$Runs = 5,
    [int]$Threads = [Environment]::ProcessorCount,
    # Multiplies the size of every data set; 1 needs about 8 GiB of free space.
    [double]$Scale = 1.0,
    [ValidateSet('small-text', 'big-text', 'big-random', 'mixed')]
    [string[]]$Sets = @('small-text', 'big-text', 'big-random', 'mixed'),
    # Tar is only ever stored, whatever is chosen here.
    [ValidateSet('fastest', 'normal')]
    [string[]]$Levels = @('fastest', 'normal'),
    [switch]$SkipSpeed,
    [switch]$SkipSecurity
)

$ErrorActionPreference = 'Stop'
$Rar = Join-Path $WinRarDir 'Rar.exe'
$WinRar = Join-Path $WinRarDir 'WinRAR.exe'
if (-not $AnvilZip) { $AnvilZip = Join-Path $PSScriptRoot '..\target\release\anvilzip-cli.exe' }
$AnvilZip = (Resolve-Path $AnvilZip).Path
foreach ($tool in $AnvilZip, $SevenZip, $Rar, $WinRar) {
    if (-not (Test-Path $tool)) { throw "Missing program: $tool" }
}

# A job object times a whole process tree and reports its peak committed memory, so the
# sandbox workers and both halves of a pipe are counted.
Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;

public static class Bench {
    [StructLayout(LayoutKind.Sequential)] struct BasicLimits {
        public long PerProcessUserTime, PerJobUserTime; public uint LimitFlags;
        public UIntPtr MinWorkingSet, MaxWorkingSet; public uint ActiveProcessLimit;
        public UIntPtr Affinity; public uint PriorityClass, SchedulingClass; }
    [StructLayout(LayoutKind.Sequential)] struct IoCounters {
        public ulong A, B, C, D, E, F; }
    [StructLayout(LayoutKind.Sequential)] struct ExtendedLimits {
        public BasicLimits Basic; public IoCounters Io;
        public UIntPtr ProcessMemory, JobMemory, PeakProcessMemory, PeakJobMemory; }
    [StructLayout(LayoutKind.Sequential)] struct Accounting {
        public long A, B, C, D; public uint PageFaults, Total, Active, Terminated; }
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)] struct StartupInfo {
        public int Cb; public string Reserved, Desktop, Title;
        public int X, Y, XSize, YSize, XChars, YChars, Fill, Flags; public short Show, Cb2;
        public IntPtr Reserved2, StdIn, StdOut, StdErr; }
    [StructLayout(LayoutKind.Sequential)] struct ProcessInfo {
        public IntPtr Process, Thread; public int Pid, Tid; }

    [DllImport("kernel32", SetLastError = true)] static extern IntPtr CreateJobObject(IntPtr a, string n);
    [DllImport("kernel32", SetLastError = true)] static extern bool SetInformationJobObject(IntPtr j, int c, ref ExtendedLimits i, int n);
    [DllImport("kernel32", SetLastError = true)] static extern bool QueryInformationJobObject(IntPtr j, int c, out ExtendedLimits i, int n, IntPtr r);
    [DllImport("kernel32", SetLastError = true)] static extern bool QueryInformationJobObject(IntPtr j, int c, out Accounting i, int n, IntPtr r);
    [DllImport("kernel32", SetLastError = true)] static extern bool AssignProcessToJobObject(IntPtr j, IntPtr p);
    [DllImport("kernel32", SetLastError = true, CharSet = CharSet.Unicode)] static extern bool CreateProcess(
        string app, StringBuilder cmd, IntPtr pa, IntPtr ta, bool inherit, uint flags, IntPtr env,
        string dir, ref StartupInfo si, out ProcessInfo pi);
    [DllImport("kernel32")] static extern uint ResumeThread(IntPtr t);
    [DllImport("kernel32")] static extern bool GetExitCodeProcess(IntPtr p, out uint code);
    [DllImport("kernel32")] static extern bool TerminateJobObject(IntPtr j, uint code);
    [DllImport("kernel32")] static extern bool CloseHandle(IntPtr h);

    public sealed class Result { public double Seconds; public long PeakBytes; public int Exit; public bool TimedOut; }

    public static Result Run(string commandLine, string directory, int timeoutSeconds) {
        IntPtr job = CreateJobObject(IntPtr.Zero, null);
        var limits = new ExtendedLimits();
        limits.Basic.LimitFlags = 0x2000; // kill on job close
        if (!SetInformationJobObject(job, 9, ref limits, Marshal.SizeOf(limits))) throw new Win32Exception();
        var si = new StartupInfo(); si.Cb = Marshal.SizeOf(si);
        ProcessInfo pi;
        // suspended, no window
        if (!CreateProcess(null, new StringBuilder(commandLine), IntPtr.Zero, IntPtr.Zero, false,
                0x00000004 | 0x08000000, IntPtr.Zero, directory, ref si, out pi)) throw new Win32Exception();
        if (!AssignProcessToJobObject(job, pi.Process)) throw new Win32Exception();
        var result = new Result();
        var watch = Stopwatch.StartNew();
        ResumeThread(pi.Thread);
        while (true) {
            Accounting state;
            QueryInformationJobObject(job, 1, out state, Marshal.SizeOf(typeof(Accounting)), IntPtr.Zero);
            if (state.Active == 0) break;
            if (watch.Elapsed.TotalSeconds > timeoutSeconds) {
                result.TimedOut = true; TerminateJobObject(job, 1); break; }
            Thread.Sleep(2);
        }
        result.Seconds = watch.Elapsed.TotalSeconds;
        uint code; GetExitCodeProcess(pi.Process, out code); result.Exit = unchecked((int)code);
        QueryInformationJobObject(job, 9, out limits, Marshal.SizeOf(limits), IntPtr.Zero);
        result.PeakBytes = (long)limits.PeakJobMemory.ToUInt64();
        CloseHandle(pi.Thread); CloseHandle(pi.Process); CloseHandle(job);
        return result;
    }

    // Data sets come from fixed seeds, so every run of the script measures the same bytes.
    static readonly string[] Words = ("archive folder worker sandbox request entry index header stream block " +
        "buffer reader writer policy limit error warning ready failed opened closed copied user session").Split(' ');

    public static void TextFile(string path, long bytes, int seed) {
        var random = new Random(seed);
        using (var writer = new StreamWriter(path, false, new UTF8Encoding(false), 1 << 20)) {
            long written = 0;
            while (written < bytes) {
                var line = new StringBuilder();
                line.Append(random.Next(1000000)).Append(' ');
                for (int i = 0; i < 9; i++) line.Append(Words[random.Next(Words.Length)]).Append(' ');
                line.Append("id=").Append(random.Next()).Append('\n');
                writer.Write(line.ToString());
                written += line.Length;
            }
        }
    }

    public static void RandomFile(string path, long bytes, int seed) {
        var random = new Random(seed);
        var buffer = new byte[1 << 20];
        using (var stream = File.Create(path)) {
            for (long left = bytes; left > 0; left -= buffer.Length) {
                random.NextBytes(buffer);
                stream.Write(buffer, 0, (int)Math.Min(left, buffer.Length));
            }
        }
    }
}
'@

$Work = Join-Path ([IO.Path]::GetTempPath()) "anvilzip-bench-$PID"
$Data = Join-Path $Work 'data'
New-Item -ItemType Directory -Force -Path $Data, $OutDir | Out-Null
$OutDir = (Resolve-Path $OutDir).Path

function New-SmallFiles([string]$Folder, [int]$Count, [int]$Seed) {
    $random = New-Object Random $Seed
    foreach ($i in 1..$Count) {
        $dir = Join-Path $Folder ('dir{0:d3}' -f ($i % 100))
        if ($i -le 100) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
        [Bench]::TextFile((Join-Path $dir "file$i.log"), $random.Next(2KB, 16KB), $Seed + $i)
    }
}

function New-DataSet([string]$Name) {
    $folder = Join-Path $Data $Name
    New-Item -ItemType Directory -Force -Path $folder | Out-Null
    switch ($Name) {
        'small-text' { New-SmallFiles $folder ([int](10000 * $Scale)) 1000 }
        'big-text' { [Bench]::TextFile("$folder\big.log", [long](512MB * $Scale), 2) }
        'big-random' { [Bench]::RandomFile("$folder\big.bin", [long](512MB * $Scale), 3) }
        'mixed' {
            New-SmallFiles $folder ([int](2000 * $Scale)) 40000
            [Bench]::TextFile("$folder\server.log", [long](128MB * $Scale), 4)
            [Bench]::RandomFile("$folder\video.bin", [long](128MB * $Scale), 5)
            foreach ($i in 1..[int](200 * $Scale)) { [Bench]::RandomFile("$folder\photo$i.jpg", 256KB, 500 + $i) }
        }
    }
}

function Get-FolderBytes([string]$Path) {
    [long](Get-ChildItem -LiteralPath $Path -Recurse -File -Force | Measure-Object Length -Sum).Sum
}

function Get-Median($Values) {
    $sorted = @($Values | Sort-Object)
    $sorted[[int][Math]::Floor($sorted.Count / 2)]
}

function Quote([string]$Text) { '"' + $Text + '"' }

function Get-PackCommand($Program, $Format, $Level, $Out, $Source) {
    $fast = $Level -eq 'fastest'
    switch ($Program) {
        'AnvilZip' {
            $l = if ($fast) { '-l 1' } else { '' }
            "$(Quote $AnvilZip) add -q -t $Threads $l --include-root $(Quote $Out) $Source"
        }
        '7-Zip' {
            $mx = if ($Format -eq 'tar') { '' } elseif ($fast) { '-mx=1' } else { '-mx=5' }
            if ($Format -eq 'tar.gz') {
                $tar = "$(Quote $SevenZip) a -ttar -so -bsp0 dummy.tar $Source"
                $gz = "$(Quote $SevenZip) a -tgzip -si $mx -mmt=$Threads -bso0 -bsp0 $(Quote $Out)"
                "cmd.exe /d /s /c `"$tar | $gz`""
            } else {
                "$(Quote $SevenZip) a -t$Format $mx -mmt=$Threads -bso0 -bsp0 $(Quote $Out) $Source"
            }
        }
        'WinRAR' {
            $m = if ($fast) { '-m1' } else { '-m3' }
            "$(Quote $WinRar) a -afzip $m -mt$Threads -ibck -inul -r $(Quote $Out) $Source"
        }
    }
}

function Get-ExtractCommand($Program, $Format, $Archive, $Dest) {
    switch ($Program) {
        'AnvilZip' { "$(Quote $AnvilZip) x -q -y -o $(Quote $Dest) $(Quote $Archive)" }
        '7-Zip' {
            if ($Format -eq 'tar.gz') {
                $gz = "$(Quote $SevenZip) x -so -bsp0 $(Quote $Archive)"
                $tar = "$(Quote $SevenZip) x -si -ttar -y -bso0 -bsp0 -o$(Quote $Dest)"
                "cmd.exe /d /s /c `"$gz | $tar`""
            } else {
                "$(Quote $SevenZip) x -y -mmt=$Threads -bso0 -bsp0 -o$(Quote $Dest) $(Quote $Archive)"
            }
        }
        '7-Zip -snz' { "$(Quote $SevenZip) x -y -snz -bso0 -bsp0 -o$(Quote $Dest) $(Quote $Archive)" }
        'WinRAR' {
            if ($Format -eq 'rar') { "$(Quote $Rar) x -y -idq -mt$Threads $(Quote $Archive) $(Quote "$Dest\")" }
            else { "$(Quote $WinRar) x -y -ibck -inul $(Quote $Archive) $(Quote "$Dest\")" }
        }
    }
}

# Deletes reserved names and other entries the ordinary file cmdlets cannot.
function Remove-Tree([string]$Path) {
    if (Test-Path -LiteralPath $Path) { cmd.exe /d /c "rd /s /q `"\\?\$Path`"" | Out-Null }
}

function Measure-Case($Set, $Operation, $Format, $Level, $Programs, $Source, $Expected) {
    $samples = @{}
    $notes = @{}
    $sizes = @{}
    foreach ($run in 1..$Runs) {
        foreach ($program in $Programs) {
            # A run that takes minutes is measured once; repeating it would add hours.
            if ($run -gt 1 -and $samples[$program][0].Seconds -gt 120) { continue }
            $tag = "$program-$Format-$Level" -replace '[ /]', ''
            $out = Join-Path $Work "$tag.$Format"
            $dest = Join-Path $Work "x-$tag"
            if ($Operation -eq 'pack') {
                Remove-Item -LiteralPath $out -Force -ErrorAction SilentlyContinue
                $command = Get-PackCommand $program $Format $Level $out $Set
            } else {
                Remove-Tree $dest
                New-Item -ItemType Directory -Force -Path $dest | Out-Null
                $command = Get-ExtractCommand $program $Format $Source $dest
            }
            $result = [Bench]::Run($command, $Data, 900)
            if ($result.TimedOut) { $notes[$program] = 'timed out' }
            elseif ($result.Exit -ne 0) { $notes[$program] = "exit code $($result.Exit)" }
            $samples[$program] += , $result
            if ($run -eq 1 -and $Operation -eq 'pack') {
                if (Test-Path -LiteralPath $out) {
                    $sizes[$program] = (Get-Item -LiteralPath $out).Length
                    $check = [Bench]::Run("$(Quote $SevenZip) t -bso0 -bsp0 $(Quote $out)", $Work, 900)
                    if ($check.Exit -ne 0) { $notes[$program] = 'archive fails 7z t' }
                    Remove-Item -LiteralPath $out -Force
                } else { $notes[$program] = 'no archive' }
            }
            elseif ($Operation -eq 'pack') { Remove-Item -LiteralPath $out -Force -ErrorAction SilentlyContinue }
            if ($Operation -eq 'extract') {
                if ((Get-FolderBytes $dest) -ne $Expected) { $notes[$program] = 'incomplete output' }
                Remove-Tree $dest
            }
        }
    }
    foreach ($program in $Programs) {
        [pscustomobject]@{
            Set = $Set; Operation = $Operation; Format = $Format; Level = $Level; Program = $program
            Runs = @($samples[$program]).Count
            Seconds = [Math]::Round((Get-Median $samples[$program].Seconds), 3)
            PeakMiB = [Math]::Round((Get-Median $samples[$program].PeakBytes) / 1MB, 1)
            Bytes = $sizes[$program]; InputBytes = $Expected; Note = $notes[$program]
        }
    }
}

function Invoke-SpeedRuns {
    $results = @()
    foreach ($set in $Sets) {
        Write-Host "== $set"
        New-DataSet $set
        $bytes = Get-FolderBytes (Join-Path $Data $set)

        foreach ($format in 'zip', '7z', 'tar', 'tar.gz') {
            $programs = @('AnvilZip', '7-Zip')
            if ($format -eq 'zip') { $programs += 'WinRAR' }
            $formatLevels = if ($format -eq 'tar') { @('store') } else { $Levels }
            foreach ($level in $formatLevels) {
                Write-Host "   pack $format $level"
                $results += Measure-Case $set 'pack' $format $level $programs $null $bytes
                $results | ConvertTo-Json | Set-Content (Join-Path $OutDir 'speed.json') -Encoding UTF8
            }
        }

        # Every program extracts the same archive: rar written by WinRAR, the rest by 7-Zip.
        foreach ($format in 'zip', '7z', 'rar', 'tar', 'tar.gz') {
            $source = Join-Path $Work "source.$format"
            $make = if ($format -eq 'rar') {
                "$(Quote $Rar) a -idq -m3 -r $(Quote $source) $set"
            } else {
                Get-PackCommand '7-Zip' $format 'normal' $source $set
            }
            $made = [Bench]::Run($make, $Data, 900)
            if ($made.Exit -ne 0) { throw "Cannot create $source (exit code $($made.Exit))" }
            Write-Host "   extract $format"
            $results += Measure-Case $set 'extract' $format 'normal' @('AnvilZip', '7-Zip', 'WinRAR') $source $bytes
            $results | ConvertTo-Json | Set-Content (Join-Path $OutDir 'speed.json') -Encoding UTF8
            Remove-Item -LiteralPath $source -Force
        }
        Remove-Tree (Join-Path $Data $set)
    }
    $results | Format-Table Set, Operation, Format, Level, Program, Runs, Seconds, PeakMiB, Bytes, Note -AutoSize |
        Out-String -Width 200
}

function Get-Crc32([byte[]]$Bytes) {
    # A gzip stream ends with the CRC-32 of its input, which .NET exposes no other way.
    $buffer = New-Object IO.MemoryStream
    $gzip = New-Object IO.Compression.GZipStream($buffer, [IO.Compression.CompressionMode]::Compress, $true)
    $gzip.Write($Bytes, 0, $Bytes.Length)
    $gzip.Dispose()
    [BitConverter]::ToUInt32($buffer.ToArray(), [int]$buffer.Length - 8)
}

# A stored-only zip writer: the libraries refuse most of the names tested here.
function Write-Zip([string]$Path, $Entries) {
    $file = New-Object IO.BinaryWriter([IO.File]::Create($Path))
    $central = New-Object IO.BinaryWriter((New-Object IO.MemoryStream))
    foreach ($entry in $Entries) {
        $name = [Text.Encoding]::UTF8.GetBytes($entry.Name)
        $data = [Text.Encoding]::UTF8.GetBytes($entry.Text)
        $crc = [uint32](Get-Crc32 $data)
        $offset = [uint32]$file.BaseStream.Position
        $file.Write([uint32]0x04034b50)
        foreach ($value in 20, 0x800, 0, 0, 0x21) { $file.Write([uint16]$value) }
        foreach ($value in $crc, $data.Length, $data.Length) { $file.Write([uint32]$value) }
        $file.Write([uint16]$name.Length); $file.Write([uint16]0); $file.Write($name); $file.Write($data)

        $madeBy = 20
        $attributes = [uint32]0
        if ($entry.Mode) { $madeBy = 0x0314; $attributes = [uint32]([long]$entry.Mode * 65536) }
        $central.Write([uint32]0x02014b50)
        foreach ($value in $madeBy, 20, 0x800, 0, 0, 0x21) { $central.Write([uint16]$value) }
        foreach ($value in $crc, $data.Length, $data.Length) { $central.Write([uint32]$value) }
        foreach ($value in $name.Length, 0, 0, 0, 0) { $central.Write([uint16]$value) }
        $central.Write($attributes); $central.Write($offset); $central.Write($name)
    }
    $start = [uint32]$file.BaseStream.Position
    $directory = $central.BaseStream.ToArray()
    $file.Write($directory)
    $file.Write([uint32]0x06054b50)
    foreach ($value in 0, 0, $Entries.Count, $Entries.Count) { $file.Write([uint16]$value) }
    $file.Write([uint32]$directory.Length); $file.Write($start); $file.Write([uint16]0)
    $file.Dispose()
}

# A ustar writer for a symbolic link followed by a file written through it.
function Write-LinkTar([string]$Path, [string]$Target) {
    $stream = [IO.File]::Create($Path)
    foreach ($entry in @(@{ Name = 'link'; Type = '2'; Link = $Target; Text = '' },
                         @{ Name = 'link/planted.txt'; Type = '0'; Link = ''; Text = 'planted' })) {
        $header = New-Object byte[] 512
        $data = [Text.Encoding]::ASCII.GetBytes($entry.Text)
        $put = { param($at, $text) $b = [Text.Encoding]::ASCII.GetBytes($text); [Array]::Copy($b, 0, $header, $at, $b.Length) }
        & $put 0 $entry.Name
        & $put 100 '0000644'; & $put 108 '0000000'; & $put 116 '0000000'
        & $put 124 ([Convert]::ToString($data.Length, 8).PadLeft(11, '0'))
        & $put 136 '00000000000'
        & $put 148 '        '
        & $put 156 $entry.Type
        & $put 157 $entry.Link
        & $put 257 "ustar`0" ; & $put 263 '00'
        $sum = ($header | Measure-Object -Sum).Sum
        & $put 148 ([Convert]::ToString([int]$sum, 8).PadLeft(6, '0') + "`0 ")
        $stream.Write($header, 0, 512)
        if ($data.Length) {
            $block = New-Object byte[] 512
            [Array]::Copy($data, $block, $data.Length)
            $stream.Write($block, 0, 512)
        }
    }
    $stream.Write((New-Object byte[] 1024), 0, 1024)
    $stream.Dispose()
}

function Write-Bomb([string]$Path) {
    Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem
    $zip = [IO.Compression.ZipFile]::Open($Path, 'Create')
    $stream = $zip.CreateEntry('zeros.bin', [IO.Compression.CompressionLevel]::Optimal).Open()
    $block = New-Object byte[] (1MB)
    foreach ($i in 1..1024) { $stream.Write($block, 0, $block.Length) }
    $stream.Dispose()
    $zip.Dispose()
}

function Get-Outcome($Case, $Root, $Dest) {
    # Everything each case tries to reach stays inside $Root, which lives in the temp folder.
    $inside = @(Get-ChildItem -LiteralPath $Dest -Recurse -Force -ErrorAction SilentlyContinue)
    $files = @($inside | Where-Object { -not $_.PSIsContainer })
    $names = ($files | ForEach-Object { $_.Name -replace [char]0x202E, '<RLO>' }) -join ', '
    $outside = @(Get-ChildItem -LiteralPath $Root -Recurse -File -Force -ErrorAction SilentlyContinue |
        Where-Object { -not $_.FullName.StartsWith("$Dest\") -and $_.Name -in 'escaped.txt', 'absolute.txt', 'planted.txt' })
    switch -Wildcard ($Case) {
        'bomb' { "wrote $([Math]::Round(($files | Measure-Object Length -Sum).Sum / 1MB)) MiB of 1024" }
        'mark-of-the-web' {
            ($files | ForEach-Object {
                $mark = Get-Item -LiteralPath $_.FullName -Stream Zone.Identifier -ErrorAction SilentlyContinue
                "$($_.Name): $(if ($mark) { 'marked' } else { 'NOT marked' })"
            }) -join ', '
        }
        'alternate-stream' {
            $streams = @($files | ForEach-Object { Get-Item -LiteralPath $_.FullName -Stream * } |
                Where-Object { $_.Stream -notin ':$DATA', 'Zone.Identifier' })
            if ($streams) { "created a hidden stream '$($streams[0].Stream)'" } else { "no hidden stream; files: $names" }
        }
        default {
            if ($outside) { "WROTE OUTSIDE the destination: $(($outside.Name) -join ', ')" }
            else { "nothing outside; files: $(if ($names) { $names } else { 'none' })" }
        }
    }
}

function Invoke-SecurityRuns {
    $probe = Join-Path $Work 'probe'
    New-Item -ItemType Directory -Force -Path $probe | Out-Null
    cmd.exe /d /c "mklink /d `"$probe\link`" `"$probe`" >nul 2>&1"
    Write-Host "This account can create symbolic links: $($LASTEXITCODE -eq 0)"
    Remove-Tree $probe

    $cases = 'parent-path', 'absolute-path', 'zip-symlink', 'tar-symlink', 'reserved-names',
        'alternate-stream', 'rtl-override', 'bomb', 'mark-of-the-web'
    $results = foreach ($case in $cases) {
        $programs = @('AnvilZip', '7-Zip', 'WinRAR')
        if ($case -eq 'mark-of-the-web') { $programs += '7-Zip -snz' }
        foreach ($program in $programs) {
            $root = Join-Path $Work "sec\$case\$($program -replace '[ /]', '')"
            $dest = Join-Path $root 'out\deep'
            $outside = Join-Path $root 'outside'
            New-Item -ItemType Directory -Force -Path $dest, $outside | Out-Null
            $format = if ($case -eq 'tar-symlink') { 'tar' } else { 'zip' }
            $archive = Join-Path $root "$case.$format"
            $text = 'harmless test file'
            switch ($case) {
                'parent-path' { Write-Zip $archive @(@{ Name = '../../escaped.txt'; Text = $text }) }
                'absolute-path' { Write-Zip $archive @(@{ Name = "$outside\absolute.txt" -replace '\\', '/'; Text = $text }) }
                'zip-symlink' {
                    Write-Zip $archive @(@{ Name = 'link'; Text = $outside; Mode = 0xA1FF },
                                         @{ Name = 'link/planted.txt'; Text = $text })
                }
                'tar-symlink' { Write-LinkTar $archive '../../outside' }
                'reserved-names' { Write-Zip $archive @('CON', 'NUL.txt', 'COM1.log', 'plain.txt' | ForEach-Object { @{ Name = $_; Text = $text } }) }
                'alternate-stream' { Write-Zip $archive @(@{ Name = 'report.txt'; Text = $text }, @{ Name = 'report.txt:hidden'; Text = $text }) }
                'rtl-override' { Write-Zip $archive @(@{ Name = "invoice$([char]0x202E)fdp.exe"; Text = $text }) }
                'bomb' { Write-Bomb $archive }
                'mark-of-the-web' {
                    Write-Zip $archive @(@{ Name = 'setup.exe'; Text = $text }, @{ Name = 'notes.txt'; Text = $text })
                    Set-Content -LiteralPath $archive -Stream Zone.Identifier -Value "[ZoneTransfer]", "ZoneId=3"
                }
            }
            $run = [Bench]::Run((Get-ExtractCommand $program $format $archive $dest), $root, 60)
            $exit = if ($run.TimedOut) { 'still running after 60 s (a dialog?)' } else { "$($run.Exit)" }
            [pscustomobject]@{ Case = $case; Program = $program; Exit = $exit; Outcome = (Get-Outcome $case $root $dest) }
            Remove-Tree $root
        }
    }
    $results | ConvertTo-Json | Set-Content (Join-Path $OutDir 'security.json') -Encoding UTF8
    $results | Format-Table Case, Program, Exit, Outcome -Wrap | Out-String -Width 200
}

try {
    $disk = (Get-Item -LiteralPath $Work).PSDrive
    if ($disk.Free -lt 8GB * [Math]::Max($Scale, 0.25)) { throw "Not enough free space in $Work" }
    Write-Host "CPU: $((Get-CimInstance Win32_Processor).Name), threads: $Threads"
    Write-Host "Windows: $([Environment]::OSVersion.Version)"
    foreach ($tool in $AnvilZip, $SevenZip, $WinRar) {
        $version = if ($tool -eq $AnvilZip) { & $tool --version } else { (Get-Item $tool).VersionInfo.ProductVersion }
        Write-Host "$(Split-Path $tool -Leaf): $version"
    }
    if (-not $SkipSecurity) { Invoke-SecurityRuns }
    if (-not $SkipSpeed) { Invoke-SpeedRuns }
} finally {
    Remove-Tree $Work
}
