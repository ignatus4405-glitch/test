#Requires -Version 5.1
<#
.SYNOPSIS
    Разбирает событие 1000 журнала Application (Application Error) и собирает контекст сбоя.
.DESCRIPTION
    Показывает расшифровку полей события, определяет разрядность приложения,
    сверяет версию упавшего модуля с файлом на диске, сообщает уровень
    исправлений Windows и ищет повторяющиеся сбои. Скрипт только читает данные
    и ничего не изменяет в системе. Права администратора не обязательны, но без
    них часть сведений о службах и процессах может быть недоступна.
.PARAMETER RecordId
    Номер записи события 1000 в журнале Application. По умолчанию разбирается
    последнее событие.
.PARAMETER Days
    За сколько дней искать повторяющиеся сбои. По умолчанию 30.
.EXAMPLE
    .\Get-AppCrashInfo.ps1
.EXAMPLE
    .\Get-AppCrashInfo.ps1 -RecordId 12345 -Days 90
.NOTES
    Значения берутся из XML события в том виде, в каком их хранит Windows,
    поэтому вывод не зависит от языка системы и разрядности вызывающего процесса.
#>
[CmdletBinding()]
param(
    [uint32]$RecordId,

    [ValidateRange(1, 3650)]
    [int]$Days = 30,

    # Только для tests/: позволяет разобрать событие на компьютере без Windows.
    [switch]$SkipPlatformCheck
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

function Get-EventDataValues {
    # Тексты элементов EventData по порядку: значения остаются такими же,
    # как в средстве просмотра событий (коды и смещения в hex без 0x).
    # Свойство Properties содержит уже разобранные типы: код исключения
    # приходит как int32, поэтому из него не получить исходный hex.
    param([Parameter(Mandatory = $true)]$Record)

    [xml]$document = $Record.ToXml()
    $container = $document.Event.EventData
    if ($null -eq $container -or $null -eq $container.Data) {
        return @()
    }
    return @(@($container.Data) | ForEach-Object { [string]$_ })
}

function ConvertFrom-HexText {
    param([string]$Text)

    if ([string]::IsNullOrWhiteSpace($Text)) {
        return $null
    }
    if ($Text -match '^(?:0[xX])?([0-9A-Fa-f]{1,16})$') {
        try {
            return [Convert]::ToInt64($matches[1], 16)
        } catch {
            return $null
        }
    }
    return $null
}

function ConvertFrom-FileTimeText {
    # Время запуска процесса хранится строкой hex: FILETIME, 100 нс с 1601 года, UTC.
    param([string]$Text)

    $value = ConvertFrom-HexText $Text
    if ($null -eq $value) {
        return $null
    }
    try {
        return [datetime]::FromFileTime($value)
    } catch {
        return $null
    }
}

function Format-HexValue {
    param($Value)

    if ($null -eq $Value) {
        return $null
    }
    return '0x{0:x}' -f $Value
}

function Get-PeMachineType {
    # Разрядность exe по заголовку PE. Нужна, чтобы учитывать перенаправление
    # файловой системы WOW64: 32-разрядный процесс видит SysWOW64 как System32.
    param([string]$Path)

    if ([string]::IsNullOrEmpty($Path) -or -not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        return $null
    }
    $machine = $null
    try {
        $stream = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
        try {
            if ($stream.Length -lt 64) {
                return $null
            }
            $reader = [System.IO.BinaryReader]::new($stream)
            $stream.Position = 0x3C
            $peOffset = $reader.ReadInt32()
            if ($peOffset -le 0 -or ($peOffset + 6) -ge $stream.Length) {
                return $null
            }
            $stream.Position = $peOffset
            if ($reader.ReadUInt32() -ne 0x00004550) {
                return $null
            }
            $machine = $reader.ReadUInt16()
        } finally {
            $stream.Dispose()
        }
    } catch {
        Write-Verbose "Заголовок PE файла $Path прочитать не удалось: $($_.Exception.Message)"
        return $null
    }

    switch ($machine) {
        0x014c { return 'x86' }
        0x8664 { return 'x64' }
        0x01c4 { return 'ARM' }
        0xaa64 { return 'ARM64' }
        default { return ('неизвестная архитектура 0x{0:x}' -f $machine) }
    }
}

function Find-KnowledgeBase {
    # Подбирает обновление по ревизии сборки: точное совпадение, затем
    # ближайшая ревизия из таблицы (номера файлов и сборки расходятся на 1-3).
    param([int]$Revision, [hashtable]$Table, [int]$Tolerance = 20)

    if ($Table.ContainsKey($Revision)) {
        return [pscustomobject]@{ Exact = $true; Revision = $Revision; Text = $Table[$Revision] }
    }
    $closest = $null
    foreach ($key in $Table.Keys) {
        $distance = [math]::Abs($key - $Revision)
        if ($distance -le $Tolerance -and ($null -eq $closest -or $distance -lt $closest.Distance)) {
            $closest = [pscustomobject]@{ Distance = $distance; Revision = $key; Text = $Table[$key] }
        }
    }
    if ($null -eq $closest) {
        return $null
    }
    return [pscustomobject]@{ Exact = $false; Revision = $closest.Revision; Text = $closest.Text }
}

# Порядок соответствует шаблону события Application Error.
$fieldNames = @(
    'Приложение'
    'Версия приложения'
    'Метка времени приложения'
    'Модуль'
    'Версия модуля'
    'Метка времени модуля'
    'Код исключения'
    'Смещение сбоя'
    'Идентификатор процесса'
    'Время запуска процесса'
    'Путь приложения'
    'Путь модуля'
    'Идентификатор отчёта'
    'Полное имя пакета'
    'Относительный идентификатор пакета'
)

$exceptionDescriptions = @{
    'c0000005' = 'STATUS_ACCESS_VIOLATION — обращение к чужой или уже освобождённой памяти.'
    'c0000006' = 'STATUS_IN_PAGE_ERROR — ошибка чтения страницы памяти с диска.'
    'c0000017' = 'STATUS_NO_MEMORY — не удалось выделить память.'
    'c000001d' = 'STATUS_ILLEGAL_INSTRUCTION — недопустимая инструкция процессора.'
    'c0000022' = 'STATUS_ACCESS_DENIED — отказ в доступе.'
    'c00000fd' = 'STATUS_STACK_OVERFLOW — переполнение стека, обычно бесконечная рекурсия.'
    'c0000135' = 'STATUS_DLL_NOT_FOUND — не найдена зависимая библиотека.'
    'c0000142' = 'STATUS_DLL_INIT_FAILED — библиотека не инициализировалась; для USER32 и GDI это часто следствие нехватки памяти или ресурсов рабочего стола.'
    'c0000374' = 'STATUS_HEAP_CORRUPTION — повреждена куча процесса.'
    'c0000409' = 'STATUS_STACK_BUFFER_OVERRUN — переполнение буфера или срабатывание защиты /GS.'
    '80000003' = 'EXCEPTION_BREAKPOINT — точка останова без обработчика.'
}

# Модули, которые чаще оказываются местом обнаружения чужого повреждения памяти, а не его причиной.
$systemModules = @(
    'ntdll.dll'
    'kernel32.dll'
    'kernelbase.dll'
    'user32.dll'
    'win32u.dll'
    'gdi32.dll'
    'gdi32full.dll'
    'combase.dll'
    'ole32.dll'
    'comctl32.dll'
    'msvcrt.dll'
    'ucrtbase.dll'
    'shell32.dll'
    'rpcrt4.dll'
)

# Проверенные выпуски Windows Server 2016 (сборка 14393). Таблица неполная:
# для остальных ревизий скрипт предложит сверить таблицу выпусков Microsoft.
$builds14393 = @{
    8524 = 'KB5070882 (23.10.2025, внеплановое обновление)'
    8519 = 'KB5066836 (14.10.2025)'
    8422 = 'KB5065427 (09.09.2025)'
    8330 = 'KB5063871 (12.08.2025)'
    8246 = 'KB5062560 (08.07.2025)'
    8148 = 'KB5061010 (10.06.2025)'
    8066 = 'KB5058383 (13.05.2025)'
    7973 = 'KB5058921 (11.04.2025, внеплановое обновление)'
}

if (-not $SkipPlatformCheck -and [Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
    throw 'Скрипт предназначен только для Windows.'
}

$record = $null
if ($PSBoundParameters.ContainsKey('RecordId')) {
    try {
        $found = @(Get-WinEvent -LogName 'Application' -FilterXPath "*[System[(EventID=1000) and (EventRecordID=$RecordId)]]" -ErrorAction Stop)
    } catch {
        throw "Запись 1000 с номером $RecordId не найдена в журнале Application. $($_.Exception.Message)"
    }
    if ($found.Count -eq 0) {
        throw "Запись 1000 с номером $RecordId не найдена в журнале Application."
    }
    $record = $found[0]
} else {
    try {
        $record = @(Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'Application Error'; Id = 1000 } -MaxEvents 1 -ErrorAction Stop)[0]
    } catch {
        throw "В журнале Application нет событий 1000. $($_.Exception.Message)"
    }
}

$values = @(Get-EventDataValues -Record $record)
if ($values.Count -lt 10) {
    throw "Событие $($record.RecordId) содержит $($values.Count) полей. Для разбора нужно не меньше 10 — вероятно, это событие другого типа."
}
while ($values.Count -lt $fieldNames.Count) {
    $values += ''
}

$exceptionRaw = $values[6]
$exceptionValue = ConvertFrom-HexText $exceptionRaw
$exceptionText = $null
if ($null -ne $exceptionValue) {
    # Код исключения — 32-разрядное значение; маска нужна, если оно пришло отрицательным.
    $exceptionText = $exceptionDescriptions[('{0:x}' -f ($exceptionValue -band 0xFFFFFFFF))]
}
if ([string]::IsNullOrEmpty($exceptionText)) {
    $exceptionText = 'Описание для этого кода в скрипте отсутствует — ищите код в документации Windows.'
}

$applicationName = $values[0]
$moduleName = $values[3]
$modulePath = $values[11]
$processIdValue = ConvertFrom-HexText $values[8]
$faultOffsetValue = ConvertFrom-HexText $values[7]
$processStart = ConvertFrom-FileTimeText $values[9]

Write-Host ''
Write-Host ('Событие 1000, запись {0}, {1:yyyy-MM-dd HH:mm:ss}' -f $record.RecordId, $record.TimeCreated)
Write-Host ''
Write-Host 'Поля события:'
for ($index = 0; $index -lt $fieldNames.Count; $index++) {
    if ([string]::IsNullOrEmpty($values[$index])) {
        continue
    }
    Write-Host ('  {0,-28} {1}' -f $fieldNames[$index], $values[$index])
}
if ($null -ne $processStart) {
    Write-Host ('  {0,-28} {1:yyyy-MM-dd HH:mm:ss} (местное время)' -f 'Время запуска (расшифровка)', $processStart)
}

$observations = New-Object System.Collections.Generic.List[string]

# Код исключения.
if ($null -ne $exceptionValue) {
    $codeText = '0x{0:x}' -f ($exceptionValue -band 0xFFFFFFFF)
} else {
    $codeText = $exceptionRaw
}
$observations.Add(('Код {0}: {1}' -f $codeText, $exceptionText))
if ($null -ne $faultOffsetValue) {
    $observations.Add(('Смещение сбоя {0}: позиция внутри модуля {1}. Без символов поставщика или дампа она показывает, где сработала ошибка, но не почему.' -f (Format-HexValue $faultOffsetValue), $moduleName))
}

# Приложение: разрядность и файл на диске.
$applicationPath = $values[10]
$applicationMachine = Get-PeMachineType $applicationPath
if ($applicationMachine) {
    $observations.Add("Разрядность приложения $applicationName — $applicationMachine (по заголовку PE).")
}

# Модуль сбоя.
if ($moduleName) {
    if ($systemModules -contains $moduleName.ToLowerInvariant()) {
        $observations.Add("$moduleName — системный модуль. Он часто фиксирует повреждение, созданное другим кодом, поэтому причину ищут в приложении, его библиотеках и драйверах, а не в самой Windows.")
    }
    if ($modulePath -and $env:WINDIR) {
        if (-not $modulePath.StartsWith($env:WINDIR, [StringComparison]::OrdinalIgnoreCase)) {
            $observations.Add("Модуль сбоя расположен вне каталога Windows: $modulePath. Это библиотека поставщика либо подменённая системная DLL — проверьте версию, подпись и происхождение.")
        }
    }

    # 32-разрядный процесс на 64-разрядной Windows загружает библиотеки из SysWOW64,
    # хотя путь в событии выглядит как System32.
    $versionCheckPath = $modulePath
    if ($applicationMachine -eq 'x86' -and $modulePath -and $env:WINDIR) {
        $system32 = Join-Path $env:WINDIR 'System32'
        $sysWow64 = Join-Path $env:WINDIR 'SysWOW64'
        if ($modulePath.StartsWith($system32, [StringComparison]::OrdinalIgnoreCase)) {
            $candidate = $sysWow64 + $modulePath.Substring($system32.Length)
            if (Test-Path -LiteralPath $candidate -PathType Leaf) {
                $versionCheckPath = $candidate
                $observations.Add("Для 32-разрядного приложения используется файл $candidate: файловая система перенаправляет System32 в SysWOW64.")
            }
        }
    }

    if ($versionCheckPath -and (Test-Path -LiteralPath $versionCheckPath -PathType Leaf)) {
        $moduleInfo = (Get-Item -LiteralPath $versionCheckPath).VersionInfo
        # FileVersion системных файлов содержит строку сборки в скобках:
        # "10.0.14393.8244 (rs1_release.250630-1851)". Сравнивается только номер.
        $moduleNumber = $moduleInfo.FileVersionRaw
        if ($null -eq $moduleNumber) {
            $moduleNumber = ($moduleInfo.FileVersion -split ' ')[0]
        }
        $eventModuleVersion = ($values[4] -split ' ')[0]
        if ($moduleNumber) {
            if ($moduleNumber -eq $eventModuleVersion) {
                $observations.Add("Файл модуля на диске не менялся после сбоя: версия $moduleNumber совпадает с событием.")
            } else {
                $observations.Add("Файл модуля на диске уже имеет версию $moduleNumber, в событии указана $eventModuleVersion. Модуль обновили или заменили после сбоя — новые проверки могут не совпадать со старым дампом.")
            }

            # Ревизия файла совпадает со сборкой Windows с точностью до нескольких единиц.
            if ($moduleNumber -match '^10\.0\.14393\.(\d+)$') {
                $moduleRevision = [int]$matches[1]
                $moduleUpdate = Find-KnowledgeBase -Revision $moduleRevision -Table $builds14393
                if ($null -ne $moduleUpdate) {
                    if ($moduleUpdate.Exact) {
                        $observations.Add("Версия модуля указывает на сборку 14393.$moduleRevision — это $($moduleUpdate.Text).")
                    } else {
                        $observations.Add("Версия модуля 10.0.14393.$moduleRevision соответствует сборке 14393.$($moduleUpdate.Revision) — $($moduleUpdate.Text); номера файлов и сборки обновлений расходятся на несколько единиц.")
                    }
                } else {
                    $observations.Add("Версия модуля указывает на сборку 14393.$moduleRevision, её нет в таблице скрипта. Сверьтесь с таблицей выпусков Windows Server 2016.")
                }
            }
        }
    } elseif ($versionCheckPath) {
        $observations.Add("Файл модуля не найден: $versionCheckPath. Приложение или обновление могли изменить состав системы.")
    }
}

# Процесс.
if ($null -ne $processIdValue) {
    $runningProcess = Get-Process -Id $processIdValue -ErrorAction SilentlyContinue
    $sameProcess = $false
    if ($null -ne $runningProcess) {
        $sameProcess = $true
        if ($null -ne $processStart) {
            try {
                if ([math]::Abs(($runningProcess.StartTime - $processStart).TotalSeconds) -gt 120) {
                    $sameProcess = $false
                }
            } catch {
                Write-Verbose "Время запуска процесса прочитать не удалось: $($_.Exception.Message)"
            }
        }
    }
    if ($sameProcess) {
        $startText = 'недоступно'
        try {
            $startText = '{0:yyyy-MM-dd HH:mm:ss}' -f $runningProcess.StartTime
        } catch {
            Write-Verbose "Время запуска процесса прочитать не удалось: $($_.Exception.Message)"
        }
        $observations.Add(('Идентификатор {0} сейчас принадлежит процессу {1}: сеанс {2}, дескрипторов {3}, запущен {4}.' -f $processIdValue, $runningProcess.ProcessName, $runningProcess.SessionId, $runningProcess.HandleCount, $startText))
        if ($runningProcess.SessionId -eq 0) {
            $observations.Add('Процесс работает в сеансе 0 без интерактивного рабочего стола — для программы с окнами это нетипичная среда.')
        }
        $observations.Add('Если сбой повторяется, снимайте число дескрипторов и объектов GDI/USER через равные промежутки: постоянный рост указывает на утечку ресурсов в приложении.')
    } else {
        $observations.Add("Процесс с идентификатором $processIdValue уже завершён или номер успел переиспользовать другой процесс. Состояние памяти после сбоя не сохранилось — нужен дамп.")
    }
}

# Служба.
$applicationLeaf = [System.IO.Path]::GetFileName($applicationName)
if ($applicationLeaf) {
    $services = @()
    try {
        $services = @(Get-CimInstance -ClassName Win32_Service -ErrorAction Stop | Where-Object {
                $_.PathName -and $_.PathName.IndexOf($applicationLeaf, [StringComparison]::OrdinalIgnoreCase) -ge 0
            })
    } catch {
        Write-Verbose "Список служб прочитать не удалось: $($_.Exception.Message)"
    }
    foreach ($service in $services) {
        $observations.Add(('Приложение зарегистрировано как служба {0}: состояние {1}, запуск {2}, учётная запись {3}.' -f $service.Name, $service.State, $service.StartMode, $service.StartName))
        if ($service.StartName -eq 'LocalSystem') {
            $observations.Add('Служба работает от имени LocalSystem в сеансе 0 и делит desktop heap с другими службами. При большом числе окон и объектов USER32 этот общий лимит становится заметным.')
        }
    }
}

# История сбоев.
$since = (Get-Date).AddDays(-$Days)
$history = @()
try {
    $history = @(Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'Application Error'; Id = 1000; StartTime = $since } -MaxEvents 1000 -ErrorAction Stop)
} catch {
    if ($_.FullyQualifiedErrorId -notlike '*NoMatchingEventsFound*') {
        Write-Verbose "История сбоев недоступна: $($_.Exception.Message)"
    }
}

$sameCrashes = New-Object System.Collections.Generic.List[datetime]
$sameModuleApplications = New-Object System.Collections.Generic.List[string]
foreach ($item in $history) {
    $itemValues = @(Get-EventDataValues -Record $item)
    if ($itemValues.Count -lt 4) {
        continue
    }
    if (-not [string]::Equals($itemValues[3], $moduleName, [StringComparison]::OrdinalIgnoreCase)) {
        continue
    }
    if ([string]::Equals($itemValues[0], $applicationName, [StringComparison]::OrdinalIgnoreCase)) {
        $sameCrashes.Add($item.TimeCreated)
    } else {
        $sameModuleApplications.Add($itemValues[0])
    }
}

if ($sameCrashes.Count -gt 0) {
    $crashTimes = @($sameCrashes | Sort-Object)
    $observations.Add(('Сбоев «{0}» в модуле {1} за {2} дн.: {3}. Первый {4:yyyy-MM-dd HH:mm:ss}, последний {5:yyyy-MM-dd HH:mm:ss}.' -f $applicationName, $moduleName, $Days, $crashTimes.Count, $crashTimes[0], $crashTimes[-1]))
    if ($crashTimes.Count -gt 1) {
        $spanHours = ($crashTimes[-1] - $crashTimes[0]).TotalHours
        if ($spanHours -gt 0) {
            $observations.Add(('Средний интервал между сбоями — около {0:N1} ч. Равномерный интервал типичен для утечки ресурсов, случайный — для ошибки в отдельной операции.' -f ($spanHours / ($crashTimes.Count - 1))))
        }
    }
} else {
    $observations.Add("За $Days дн. других сбоев этого приложения в том же модуле нет (проверялись последние 1000 событий 1000).")
}
if ($sameModuleApplications.Count -gt 0) {
    $otherNames = @($sameModuleApplications | Sort-Object -Unique)
    $observations.Add(('В модуле {0} падали и другие приложения: {1}. Для системного модуля это довод в пользу общей причины — обновлений, антивируса, драйвера или нехватки ресурсов.' -f $moduleName, ($otherNames -join ', ')))
}

# Сборка Windows.
$currentVersion = $null
$ubr = $null
try {
    $currentVersion = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction Stop
    # UBR появился в Windows 10; в PowerShell 5.1 строгий режим требует проверки свойства.
    if ($currentVersion.PSObject.Properties['UBR']) {
        $ubr = $currentVersion.UBR
    }
} catch {
    Write-Verbose "Сведения о версии Windows прочитать не удалось: $($_.Exception.Message)"
}
if ($null -ne $currentVersion -and $currentVersion.CurrentBuild) {
    $buildNumber = [string]$currentVersion.CurrentBuild
    $revision = $ubr
    $buildText = if ($null -ne $revision) { "$buildNumber.$revision" } else { $buildNumber }
    $osLine = "Система: Windows $($currentVersion.ProductName), сборка $buildText"
    if ($null -ne $revision -and $buildNumber -eq '14393') {
        if ($builds14393.ContainsKey([int]$revision)) {
            $osLine += ", $($builds14393[[int]$revision])"
        } else {
            $osLine += '. Обновление по таблице скрипта не определено — сверьтесь с таблицей выпусков Microsoft.'
        }
    }
    if (-not $osLine.EndsWith('.')) {
        $osLine += '.'
    }
    $observations.Add($osLine)

    if ($buildNumber -eq '14393') {
        $observations.Add('Windows Server 2016: поддержка заканчивается 12.01.2027, после этой даты обновления безопасности не выпускаются.')
    }
}

# Desktop heap — общий лимит объектов USER32 для служб в сеансе 0.
$desktopHeapText = $null
try {
    $subSystems = (Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\SubSystems' -ErrorAction Stop).Windows
    if ($subSystems -match 'SharedSection=(\d+),(\d+)(?:,(\d+))?') {
        if ([string]::IsNullOrEmpty($matches[3])) {
            $desktopHeapText = "SharedSection=...,$($matches[2]) без третьего значения: неинтерактивные службы используют общий desktop heap интерактивных сеансов."
        } else {
            $desktopHeapText = "SharedSection: интерактивный $($matches[2]) КБ, неинтерактивный $($matches[3]) КБ на рабочий стол."
        }
    }
} catch {
    Write-Verbose "Параметры desktop heap прочитать не удалось: $($_.Exception.Message)"
}

Write-Host ''
Write-Host 'Что показывает событие:'
foreach ($line in $observations) {
    Write-Host "  - $line"
}

if ($desktopHeapText) {
    Write-Host ''
    Write-Host "Desktop heap: $desktopHeapText"
}

Write-Host ''
Write-Host 'Что делать:'
Write-Host '  1. Включите локальный дамп для упавшего приложения (README, «Разбор события 1000») и дождитесь повторения сбоя.'
Write-Host '     Сбор локальных дампов: https://learn.microsoft.com/windows/win32/wer/collecting-user-mode-dumps'
Write-Host '  2. Следите за дескрипторами и объектами GDI/USER процесса: постоянный рост указывает на утечку.'
Write-Host '  3. Сверьте приложение и его библиотеки с версией, которую поддерживает поставщик.'
Write-Host '  4. Передайте поставщику дамп, код исключения, смещение сбоя и идентификатор отчёта из этого события.'
Write-Host ''
