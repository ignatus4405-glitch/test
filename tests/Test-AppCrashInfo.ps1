# Тестовая обвязка для Get-AppCrashInfo.ps1.
# Подменяет Get-WinEvent, Get-CimInstance и Get-Process данными события,
# которое показано на снимке экрана в задаче, поэтому проверять разбор можно
# без Windows Server. Запуск из корня репозитория:
#     powershell -File tests\Test-AppCrashInfo.ps1
#     pwsh -File tests/Test-AppCrashInfo.ps1

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$script:failures = 0
$script:checks = 0

function Assert-Contains {
    param([string]$Haystack, [string]$Needle, [string]$Message)
    $script:checks++
    if ($Haystack.Contains($Needle)) {
        Write-Host "  OK   $Message"
    } else {
        $script:failures++
        Write-Host "  FAIL $Message (не найдено: $Needle)"
    }
}

function Assert-NotContains {
    param([string]$Haystack, [string]$Needle, [string]$Message)
    $script:checks++
    if (-not $Haystack.Contains($Needle)) {
        Write-Host "  OK   $Message"
    } else {
        $script:failures++
        Write-Host "  FAIL $Message (не должно быть: $Needle)"
    }
}

function New-MockRecord {
    # Строит объект с интерфейсом System.Diagnostics.Eventing.Reader.EventLogRecord:
    # RecordId, TimeCreated, Properties[i].Value и ToXml().
    param(
        [long]$RecordId,
        [datetime]$TimeCreated,
        [hashtable]$Data,
        [switch]$TypedProperties
    )

    $order = @(
        'ApplicationName', 'ApplicationVersion', 'ApplicationTimeStamp',
        'ModuleName', 'ModuleVersion', 'ModuleTimeStamp', 'ExceptionCode',
        'FaultOffset', 'ProcessId', 'ProcessStartTime', 'ApplicationPath',
        'ModulePath', 'ReportId', 'PackageFullName', 'PackageRelativeId'
    )

    $xmlValues = [ordered]@{}
    foreach ($name in $order) {
        $xmlValues[$name] = [string]$Data[$name]
    }
    $properties = New-Object System.Collections.Generic.List[object]
    foreach ($name in $order) {
        $properties.Add([pscustomobject]@{ Value = [string]$Data[$name] })
    }

    if ($TypedProperties) {
        # Windows хранит ExceptionCode как int32 и ProcessId как uint32;
        # в XML при этом остаются hex-значения из события.
        $exceptionIndex = [array]::IndexOf($order, 'ExceptionCode')
        $processIndex = [array]::IndexOf($order, 'ProcessId')
        $startIndex = [array]::IndexOf($order, 'ProcessStartTime')
        $properties[$exceptionIndex].Value = [int][Convert]::ToInt32($Data['ExceptionCode'], 16)
        $properties[$processIndex].Value = [uint32][Convert]::ToUInt32($Data['ProcessId'], 16)
        $properties[$startIndex].Value = [datetime]::FromFileTime([Convert]::ToInt64($Data['ProcessStartTime'], 16))
    }

    $dataXml = ''
    foreach ($value in $xmlValues.Values) {
        $dataXml += '<Data>' + [System.Security.SecurityElement]::Escape($value) + '</Data>'
    }
    $systemTime = $TimeCreated.ToUniversalTime().ToString('o')
    $xmlText = '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">' +
    '<System><Provider Name="Application Error"/><EventID>1000</EventID>' +
    "<EventRecordID>$RecordId</EventRecordID>" +
    "<TimeCreated SystemTime='$systemTime'/></System>" +
    "<EventData>$dataXml</EventData></Event>"

    $record = [pscustomobject]@{
        RecordId    = $RecordId
        TimeCreated = $TimeCreated
        Id          = 1000
        Properties  = $properties.ToArray()
    }
    $record | Add-Member -MemberType ScriptMethod -Name ToXml -Value ([scriptblock]::Create('return $this.XmlText')) -Force
    $record | Add-Member -MemberType NoteProperty -Name XmlText -Value $xmlText -Force
    return $record
}

# Временный каталог вместо C:\Windows\System32, чтобы проверить сверку версии
# модуля с файлом на диске, не трогая системные каталоги.
$script:fakeWindows = Join-Path ([System.IO.Path]::GetTempPath()) ('fakewin-' + [guid]::NewGuid().ToString('N'))
$fakeSystem32 = Join-Path $script:fakeWindows 'System32'
New-Item -ItemType Directory -Path $fakeSystem32 -Force | Out-Null

function New-FakeModuleCopy {
    # Копирует исполняемый файл текущего процесса под нужным именем. На Windows
    # это PE-файл, поэтому разбор заголовка работает как с настоящим модулем.
    param([string]$Destination)

    $source = [System.Diagnostics.Process]::GetCurrentProcess().MainModule.FileName
    if (-not $source) {
        $source = Join-Path $PSHOME 'pwsh.exe'
    }
    Copy-Item -LiteralPath $source -Destination $Destination -Force
    return $source
}

# --- Данные из события на снимке экрана -------------------------------------
$sceneData = @{
    ApplicationName      = 'scheduler.exe'
    ApplicationVersion   = '1.0.0.65'
    ApplicationTimeStamp = '2a425e19'
    ModuleName           = 'USER32.dll'
    ModuleVersion        = '10.0.14393.8244'
    ModuleTimeStamp      = '6863628e'
    ExceptionCode        = 'c0000005'
    FaultOffset          = '0000f716'
    ProcessId            = '2554'
    ProcessStartTime     = '01dd8b966fc20b13'
    ApplicationPath      = 'D:\ConsPlusBel\RobotCons\scheduler.exe'
    ModulePath           = 'C:\Windows\System32\USER32.dll'
    ReportId             = 'e378f9de-06d0-4489-99df-073bc31a40ff'
    PackageFullName      = ''
    PackageRelativeId    = ''
}
$sceneTime = [datetime]'2026-12-14T06:43:41'

# Путь модуля указывает во временный каталог: так проверяется сверка версии
# из события с файлом на диске и отсутствие ложного предупреждения о подмене.
$env:WINDIR = $script:fakeWindows
$fakeModulePath = Join-Path $fakeSystem32 'USER32.dll'
$null = New-FakeModuleCopy $fakeModulePath
$sceneData.ModulePath = $fakeModulePath
$sceneData.ApplicationPath = $fakeModulePath

# Запись со свойствами-строками: модуль подделан во временном каталоге, поэтому
# версия из события совпадает с файлом на диске.
$sceneRecord = New-MockRecord -RecordId 4242 -TimeCreated $sceneTime -Data $sceneData

# Запись с типизированными свойствами для настоящего C:\Windows\System32\USER32.dll:
# версия из события заведомо не совпадает с файлом, поэтому проверяется ветка
# «модуль обновили после сбоя» и показ версии из события.
$typedData = $sceneData.Clone()
$typedData.ModulePath = 'C:\Windows\System32\USER32.dll'
$typedData.ApplicationPath = 'D:\ConsPlusBel\RobotCons\scheduler.exe'
$typedData.ModuleVersion = '10.0.14393.8244'
$typedRecord = New-MockRecord -RecordId 4243 -TimeCreated ($sceneTime.AddHours(-1)) -Data $typedData -TypedProperties

$otherData = $sceneData.Clone()
$otherData.ApplicationName = 'explorer.exe'
$otherData.ApplicationPath = 'C:\Windows\explorer.exe'
$otherRecord = New-MockRecord -RecordId 4244 -TimeCreated ($sceneTime.AddDays(-2)) -Data $otherData

$earlierData = $sceneData.Clone()
$earlierRecord = New-MockRecord -RecordId 4245 -TimeCreated ($sceneTime.AddDays(-5)) -Data $earlierData

# Событие той же программы, но версия модуля в событии другая: проверяется
# текст «в событии указана ...» именно для версии из события.
$changedData = $typedData.Clone()
$changedData.ModuleVersion = '10.0.14393.9999'
$changedRecord = New-MockRecord -RecordId 4250 -TimeCreated $sceneTime -Data $changedData -TypedProperties

# Состояние подмены: какие записи считать историей и что вернуть по умолчанию.
$script:primaryRecord = $sceneRecord
$script:historyRecords = @($typedRecord, $otherRecord, $earlierRecord)

function Get-WinEvent {
    [CmdletBinding()]
    param(
        [hashtable]$FilterHashtable,
        [string]$FilterXPath,
        [string]$LogName,
        [int]$MaxEvents
    )

    if ($FilterXPath) {
        if ($FilterXPath -match 'EventRecordID=4242') { return @($sceneRecord) }
        if ($FilterXPath -match 'EventRecordID=4243') { return @($typedRecord) }
        if ($FilterXPath -match 'EventRecordID=4250') { return @($changedRecord) }
        return @()
    }
    if ($FilterHashtable -and $FilterHashtable.ContainsKey('StartTime')) {
        return $script:historyRecords
    }
    return @($script:primaryRecord)
}

function Get-CimInstance {
    [CmdletBinding()]
    param([string]$ClassName)

    if ($ClassName -ne 'Win32_Service') { return @() }
    return @([pscustomobject]@{
            Name      = 'RobotConsScheduler'
            PathName  = '"D:\ConsPlusBel\RobotCons\scheduler.exe"'
            StartName = 'LocalSystem'
            StartMode = 'Auto'
            State     = 'Running'
        })
}

# Подмена: флаг позволяет проверить случай, когда процесс уже завершён.
$script:processAlive = $true

function Get-Process {
    [CmdletBinding()]
    param([int]$Id)

    if (-not $script:processAlive) {
        return $null
    }
    return [pscustomobject]@{
        Id          = $Id
        ProcessName = 'scheduler'
        SessionId   = 0
        HandleCount = 1234
        StartTime   = ([datetime]::FromFileTime([Convert]::ToInt64($sceneData.ProcessStartTime, 16)))
    }
}

function Get-ItemProperty {
    [CmdletBinding()]
    param([string]$Path)

    # На Windows эти ключи читаются по-настоящему; на других платформах
    # возвращаются значения теста, чтобы проверить строку про сборку.
    if ([Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT) {
        Microsoft.PowerShell.Management\Get-ItemProperty -Path $Path
        return
    }
    if ($Path -like '*CurrentVersion*') {
        return [pscustomobject]@{
            ProductName  = 'Windows Server 2016 Standard'
            CurrentBuild = '14393'
            UBR          = 8244
        }
    }
    return [pscustomobject]@{ Windows = 'SystemRoot\system32\csrss.exe ObjectDirectory=\Windows SharedSection=1024,20480,768 Windows=On SubSystemType=Windows' }
}

$scriptPath = Join-Path (Split-Path -Parent $PSScriptRoot) 'Get-AppCrashInfo.ps1'
$output = (& $scriptPath -Days 30 -SkipPlatformCheck 3>&1 6>&1 | Out-String)

Write-Host 'Последнее событие, свойства-строки:'
Assert-Contains $output 'запись 4242' 'по умолчанию берётся последняя запись'
Assert-Contains $output 'scheduler.exe' 'приложение показано'
Assert-Contains $output '0xc0000005' 'код исключения в hex'
Assert-Contains $output 'STATUS_ACCESS_VIOLATION' 'код расшифрован'
Assert-Contains $output '0xf716' 'смещение сбоя в hex'
Assert-Contains $output 'Сбоев «scheduler.exe» в модуле USER32.dll за 30 дн.: 2' 'повторы приложения сосчитаны'
Assert-Contains $output 'explorer.exe' 'другие приложения в том же модуле найдены'
Assert-Contains $output 'сеанс 0' 'замечен процесс в сеансе 0'
Assert-Contains $output 'от имени LocalSystem' 'служба распознана'
Assert-Contains $output 'USER32.dll — системный модуль' 'модуль классифицирован как системный'
Assert-Contains $output 'Windows Server 2016' 'версия Windows показана'
Assert-Contains $output 'сборка 14393.8244' 'сборка Windows и таблица обновлений'
Assert-Contains $output 'KB5062560' 'обновление по ревизии 8244 определено'
Assert-Contains $output 'Desktop heap: SharedSection: интерактивный 20480 КБ, неинтерактивный 768 КБ' 'desktop heap разобран'

Write-Host ''
$typedOutput = (& $scriptPath -RecordId 4243 -Days 30 -SkipPlatformCheck 3>&1 6>&1 | Out-String)

Write-Host 'Запись по номеру, типизированные свойства:'
Assert-Contains $typedOutput 'запись 4243' 'запись выбрана по RecordId'
Assert-Contains $typedOutput '0xc0000005' 'код исключения не превратился в -1073741819'
Assert-NotContains $typedOutput '-1073741819' 'десятичный код не показывается'
Assert-Contains $typedOutput 'Идентификатор 2554' 'идентификатор процесса в hex'
$expectedStart = '{0:yyyy-MM-dd HH:mm:ss}' -f [datetime]::FromFileTime([Convert]::ToInt64($sceneData.ProcessStartTime, 16))
Assert-Contains $typedOutput 'Файл модуля на диске' 'версия модуля сверена с файлом на диске'
Assert-Contains $typedOutput 'уже имеет версию' 'расхождение с версией из события распознано'
Assert-Contains $typedOutput $expectedStart 'время запуска процесса расшифровано из FILETIME'

Write-Host ''
Write-Host 'Версия модуля в событии другая:'
$script:historyRecords = @()
$changedOutput = (& $scriptPath -RecordId 4250 -Days 30 -SkipPlatformCheck 3>&1 6>&1 | Out-String)
Assert-Contains $changedOutput 'в событии указана 10.0.14393.9999' 'версия из события показана'

Write-Host ''
$script:processAlive = $false
$goneOutput = (& $scriptPath -RecordId 4243 -Days 30 -SkipPlatformCheck 3>&1 6>&1 | Out-String)
Write-Host 'Процесс уже завершён:'
Assert-Contains $goneOutput 'уже завершён' 'завершённый процесс не путается с чужим'
Assert-NotContains $goneOutput 'дескрипторов' 'сведения о живом процессе не появляются'

if (Test-Path -LiteralPath $script:fakeWindows) {
    Remove-Item -LiteralPath $script:fakeWindows -Recurse -Force -ErrorAction SilentlyContinue
}

Write-Host ''
if ($script:failures -gt 0) {
    Write-Host "Провалено проверок: $($script:failures) из $($script:checks)"
    exit 1
}
Write-Host "Все проверки пройдены: $($script:checks)."
exit 0
