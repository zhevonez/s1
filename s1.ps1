<#
.SYNOPSIS
    Универсальное извлечение сохранённых профилей Wi-Fi и их паролей в открытом виде.

.DESCRIPTION
    Совместим с PowerShell 2.0+ (Windows 7 SP1 — Windows 11, Windows Server).
    - Автоматически переключает кодировку консоли на UTF-8 для корректной работы с кириллицей.
    - Не зависит от языка ОС (использует структурный RegEx-парсинг и мультиязычные маркеры).
    - Контролирует службу wlansvc (включает при Disabled, запускает при Stopped, обрабатывает отсутствие).
    - Метод 1: Быстрый in-memory парсинг через netsh wlan (key=clear).
    - Метод 2 (Fallback): Прямой разбор XML-профилей из ProgramData\Microsoft\Wlansvc\Profiles\Interfaces.

.NOTES
    Для автозапуска остановленной службы wlansvc требуются права администратора.
#>

function ConvertFrom-HexToBytes {
    param([string]$HexString)
    if ([string]::IsNullOrEmpty($HexString)) { return $null }
    $clean = $HexString -replace '\s+', ''
    if (($clean.Length % 2) -ne 0 -or $clean -notmatch '^[0-9A-Fa-f]+$') { return $null }
    $byteCount = $clean.Length / 2
    $bytes = New-Object byte[] $byteCount
    for ($i = 0; $i -lt $byteCount; $i++) {
        $bytes[$i] = [Convert]::ToByte($clean.Substring($i * 2, 2), 16)
    }
    return $bytes
}

function Unprotect-WlanKeyMaterial {
    param([string]$HexMaterial)
    $cipherBytes = ConvertFrom-HexToBytes -HexString $HexMaterial
    if ($null -eq $cipherBytes -or $cipherBytes.Length -eq 0) { return $null }

    try {
        Add-Type -AssemblyName System.Security -ErrorAction Stop
    } catch {
        return $null
    }

    $scopes = @(
        [System.Security.Cryptography.DataProtectionScope]::LocalMachine,
        [System.Security.Cryptography.DataProtectionScope]::CurrentUser
    )
    foreach ($scope in $scopes) {
        try {
            $plainBytes = [System.Security.Cryptography.ProtectedData]::Unprotect($cipherBytes, $null, $scope)
            if ($null -ne $plainBytes -and $plainBytes.Length -gt 0) {
                $decoded = [System.Text.Encoding]::UTF8.GetString($plainBytes).TrimEnd([char]0)
                if (-not [string]::IsNullOrEmpty($decoded)) {
                    return $decoded
                }
            }
        } catch {
            # DPAPI-ключ привязан к контексту SYSTEM или другому пользователю
        }
    }
    return $null
}

function Get-WifiProfilesViaNetsh {
    $profilesRaw = & netsh wlan show profiles 2>$null
    $netshExit = $LASTEXITCODE

    if ($netshExit -ne 0 -and $null -eq $profilesRaw) {
        return $null
    }

    $seen = @{}
    $profileNames = New-Object System.Collections.ArrayList

    if ($null -ne $profilesRaw) {
        foreach ($line in $profilesRaw) {
            if ([string]::IsNullOrEmpty($line)) { continue }
            # Инвариант для всех локалей: строка профиля начинается с отступа и содержит "Метка : Имя"
            if ($line -match '^\s+[^:]+?:\s*(.+)$') {
                $name = $matches[1].Trim()
                if (-not [string]::IsNullOrEmpty($name) -and -not $seen.ContainsKey($name)) {
                    $seen[$name] = $true
                    [void]$profileNames.Add($name)
                }
            }
        }
    }

    if ($profileNames.Count -eq 0) {
        if ($netshExit -ne 0) { return $null }
        return @()
    }

    # Мультиязычные маркеры для точного сопоставления полей в дополнение к структурному разбору
    $rxAuthKey    = '^(Authentication|Аутентификация|Authentifizierung|Authentification|Autenticaci[oó]n|Autenticazione|Autentica[çc][aã]o|Uwierzytelnianie|Автентифікація|身份验证|認証|인증)$'
    $rxKeyContent = '^(Key Content|Содержимое ключа|Schl[üu]sselinhalt|Contenu de la cl[ée]|Contenido de la clave|Contenuto chiave|Conte[úu]do da [Cc]have|Zawarto[śs][ćc] klucza|Вміст ключа|关键内容|キー コンテンツ|키 콘텐츠)$'
    $rxOpenAuth   = '^(Open|OWE|Enhanced Open|Открытая|Offen|Ouvert|Abierta|Aperta|Aberta|Otwarte|Відкрита|开放式|オープン)$'
    $rxNoneCipher = '^(None|Нет|Keine|Aucun|Ninguno|Ninguna|Nessuno|Nenhum|Brak|Немає|无|なし)$'
    $rxAbsentVal  = '^(Absent|Отсутствует|Nicht vorhanden|Ausente|Assente|Brak|Відсутній|无|なし)$'
    $rxNonPwdKeys = '(802\.1X|FIPS|PMK|Pre-auth|Authentication|Cipher|Security key|Аутентификация|Шифр|Ключ безопасности)'
    $rxNonPwdVals = '^(Absent|Present|Enabled|Disabled|Отсутствует|Присутствует|Включено|Отключено|None|Нет)$'

    $results = New-Object System.Collections.ArrayList

    foreach ($pName in $profileNames) {
        $detailLines = & netsh wlan show profile "name=$pName" key=clear 2>$null
        if ($null -eq $detailLines) {
            [void]$results.Add((New-Object PSObject -Property @{
                SSID           = $pName
                Authentication = '[Недоступно]'
                Password       = '[Ошибка чтения профиля]'
            }))
            continue
        }

        # Разделяем вывод по секциям с подчёркиванием "---"; секция безопасности всегда №3
        $sectionIndex = 0
        $secPairs = New-Object System.Collections.ArrayList

        foreach ($dLine in $detailLines) {
            if ([string]::IsNullOrEmpty($dLine)) { continue }
            $trimmedLine = $dLine.TrimEnd("`r", "`n")

            # Если профиль привязан к нескольким адаптерам, останавливаемся на начале второго блока
            if ($sectionIndex -ge 3 -and $trimmedLine -match '^={5,}$') {
                break
            }
            if ($trimmedLine -match '^\s*-{5,}\s*$') {
                $sectionIndex++
                continue
            }
            if ($sectionIndex -eq 3 -and $trimmedLine -match '^\s+([^:]+?)\s*:\s*(.*)$') {
                [void]$secPairs.Add((New-Object PSObject -Property @{
                    Key   = $matches[1].Trim()
                    Value = $matches[2].Trim()
                }))
            }
        }

        $authType = '[Неизвестно]'
        $cipherType = ''
        $password = $null
        $hasOneX = $false
        $hasAbsentFlag = $false

        if ($secPairs.Count -gt 0) {
            # 1. Извлечение типа аутентификации (по маркеру или 1-й строке секции)
            $authFound = $false
            foreach ($pair in $secPairs) {
                if ($pair.Key -match $rxAuthKey) {
                    $authType = $pair.Value
                    $authFound = $true
                    break
                }
            }
            if (-not $authFound) {
                $authType = $secPairs[0].Value
            }
            if ($secPairs.Count -ge 2) {
                $cipherType = $secPairs[1].Value
            }

            # 2. Поиск ключа по мультиязычным маркерам и проверка служебных флагов
            foreach ($pair in $secPairs) {
                if ($pair.Key -match '802\.1X') { $hasOneX = $true }
                if ($pair.Value -match $rxAbsentVal) { $hasAbsentFlag = $true }
                if ($pair.Key -match $rxKeyContent -and -not [string]::IsNullOrEmpty($pair.Value)) {
                    $password = $pair.Value
                    break
                }
            }

            # 3. Структурный fallback для неизвестных локалей ОС (пароль — последняя строка секции безопасности)
            if ($null -eq $password -and $secPairs.Count -ge 4 -and -not $hasOneX -and -not $hasAbsentFlag) {
                $lastPair = $secPairs[$secPairs.Count - 1]
                if ($lastPair.Key -notmatch $rxNonPwdKeys -and $lastPair.Value -notmatch $rxNonPwdVals -and -not [string]::IsNullOrEmpty($lastPair.Value)) {
                    $password = $lastPair.Value
                }
            }
        }

        # 4. Классификация открытых и корпоративных сетей
        if ([string]::IsNullOrEmpty($password)) {
            if ($hasOneX -or $authType -match '(Enterprise|802\.1X|предприяти)') {
                $password = '[Корпоративная сеть (802.1X)]'
            } elseif (($authType -match $rxOpenAuth -and ($cipherType -match $rxNoneCipher -or [string]::IsNullOrEmpty($cipherType))) -or $hasAbsentFlag) {
                $password = '[Открытая сеть / Без пароля]'
            } else {
                $password = '[Ключ отсутствует или скрыт политикой]'
            }
        }

        [void]$results.Add((New-Object PSObject -Property @{
            SSID           = $pName
            Authentication = $authType
            Password       = $password
        }))
    }

    return ,$results.ToArray()
}

function Get-WifiProfilesViaXmlFallback {
    $progData = if ($env:ProgramData) { $env:ProgramData } else { Join-Path $env:SystemDrive 'ProgramData' }
    $interfacesPath = Join-Path $progData 'Microsoft\Wlansvc\Profiles\Interfaces'

    if (-not (Test-Path -LiteralPath $interfacesPath)) {
        Write-Host "[!] Резервный каталог профилей не найден: $interfacesPath" -ForegroundColor Yellow
        return @()
    }

    $xmlFiles = @(Get-ChildItem -LiteralPath $interfacesPath -Filter '*.xml' -Recurse -ErrorAction SilentlyContinue | Where-Object { -not $_.PSIsContainer })
    if ($xmlFiles.Count -eq 0) {
        return @()
    }

    $results = New-Object System.Collections.ArrayList
    $seenSsid = @{}

    foreach ($file in $xmlFiles) {
        try {
            $rawXml = [System.IO.File]::ReadAllText($file.FullName, [System.Text.Encoding]::UTF8)
            [xml]$xml = $rawXml

            $wlanProfile = $xml.WLANProfile
            if ($null -eq $wlanProfile) { continue }

            $ssid = $null
            if ($null -ne $wlanProfile.SSIDConfig -and $null -ne $wlanProfile.SSIDConfig.SSID) {
                $ssidNode = $wlanProfile.SSIDConfig.SSID | Select-Object -First 1
                if ($null -ne $ssidNode) {
                    $ssid = $ssidNode.name
                    if ([string]::IsNullOrEmpty($ssid) -and -not [string]::IsNullOrEmpty($ssidNode.hex)) {
                        $ssidBytes = ConvertFrom-HexToBytes -HexString $ssidNode.hex
                        if ($null -ne $ssidBytes) {
                            $ssid = [System.Text.Encoding]::UTF8.GetString($ssidBytes)
                        }
                    }
                }
            }
            if ([string]::IsNullOrEmpty($ssid)) { $ssid = $wlanProfile.name }
            if ([string]::IsNullOrEmpty($ssid)) { $ssid = $file.BaseName }
            if ($seenSsid.ContainsKey($ssid)) { continue }
            $seenSsid[$ssid] = $true

            $auth = '[Неизвестно]'
            $enc = ''
            $useOneX = 'false'
            $sharedKeyNode = $null

            if ($null -ne $wlanProfile.MSM -and $null -ne $wlanProfile.MSM.security) {
                $secNode = $wlanProfile.MSM.security
                $authNode = $secNode.authEncryption | Select-Object -First 1
                if ($null -ne $authNode) {
                    if (-not [string]::IsNullOrEmpty($authNode.authentication)) { $auth = $authNode.authentication }
                    if (-not [string]::IsNullOrEmpty($authNode.encryption)) { $enc = $authNode.encryption }
                    if (-not [string]::IsNullOrEmpty($authNode.useOneX)) { $useOneX = $authNode.useOneX }
                }
                $sharedKeyNode = $secNode.sharedKey | Select-Object -First 1
            }

            $authDisplay = if (-not [string]::IsNullOrEmpty($enc) -and $enc -ne 'none') { "$auth ($enc)" } else { $auth }
            $password = $null

            if ($null -eq $sharedKeyNode) {
                if ($useOneX -eq 'true') {
                    $password = '[Корпоративная сеть (802.1X)]'
                } else {
                    $password = '[Открытая сеть / Без пароля]'
                }
            } else {
                $keyMat = $sharedKeyNode.keyMaterial
                $isProtected = $sharedKeyNode.protected

                if ([string]::IsNullOrEmpty($keyMat)) {
                    $password = '[Открытая сеть / Без пароля]'
                } elseif ($isProtected -eq 'false') {
                    $password = $keyMat
                } else {
                    $decrypted = Unprotect-WlanKeyMaterial -HexMaterial $keyMat
                    if (-not [string]::IsNullOrEmpty($decrypted)) {
                        $password = $decrypted
                    } else {
                        $password = '[Зашифровано DPAPI (требуется wlansvc / SYSTEM)]'
                    }
                }
            }

            [void]$results.Add((New-Object PSObject -Property @{
                SSID           = $ssid
                Authentication = $authDisplay
                Password       = $password
            }))
        } catch {
            # Пропускаем повреждённый или недоступный XML-файл без вывода красного стека
        }
    }

    return ,$results.ToArray()
}

function Invoke-WifiPasswordExtractor {
    $origConsoleOut = $null
    $origOutputEnc = $OutputEncoding
    $encodingChanged = $false

    try {
        # 1. Настройка UTF-8 кодировки консоли (защита от кракозябр при кириллице)
        try {
            $origConsoleOut = [Console]::OutputEncoding
            $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
            [Console]::OutputEncoding = $utf8NoBom
            $OutputEncoding = $utf8NoBom
            $chcpPath = Join-Path $env:SystemRoot 'System32\chcp.com'
            if (Test-Path -LiteralPath $chcpPath) {
                & $chcpPath 65001 2>$null | Out-Null
            }
            $encodingChanged = $true
        } catch {
            # Хосты без консольного дескриптора (например, PowerShell ISE) используют системную кодировку
        }

        Write-Host "[*] Проверка службы автонастройки беспроводной сети (wlansvc)..." -ForegroundColor Yellow

        # 2. Автономная проверка и запуск службы wlansvc
        $useFallback = $false
        $wlanSvc = Get-Service -Name 'wlansvc' -ErrorAction SilentlyContinue

        if ($null -eq $wlanSvc) {
            Write-Host "[!] Служба wlansvc не найдена в системе (например, Windows Server без роли WLAN). Переход к резервному методу..." -ForegroundColor Yellow
            $useFallback = $true
        } elseif ($wlanSvc.Status -ne 'Running') {
            Write-Host "[!] Служба wlansvc остановлена (статус: $($wlanSvc.Status)). Попытка запуска..." -ForegroundColor Yellow
            try {
                $regPath = 'HKLM:\SYSTEM\CurrentControlSet\Services\wlansvc'
                if (Test-Path -LiteralPath $regPath) {
                    $startVal = (Get-ItemProperty -LiteralPath $regPath -Name 'Start' -ErrorAction SilentlyContinue).Start
                    if ($startVal -eq 4) {
                        Write-Host "[!] Служба wlansvc отключена (Disabled). Переключение типа запуска на Manual..." -ForegroundColor Yellow
                        Set-Service -Name 'wlansvc' -StartupType Manual -ErrorAction Stop
                    }
                }
                Start-Service -Name 'wlansvc' -ErrorAction Stop
                $wlanSvc.WaitForStatus('Running', [TimeSpan]::FromSeconds(10))
                Write-Host "[+] Служба wlansvc успешно запущена." -ForegroundColor Green
            } catch {
                Write-Host "[!] Не удалось запустить службу wlansvc (возможно, недостаточно прав администратора). Переход к резервному методу..." -ForegroundColor Yellow
                $useFallback = $true
            }
        } else {
            Write-Host "[+] Служба wlansvc активна." -ForegroundColor Green
        }

        # 3. Извлечение профилей (Метод 1 -> Fallback на Метод 2)
        $wifiProfiles = $null

        if (-not $useFallback) {
            Write-Host "[*] Извлечение профилей через netsh wlan..." -ForegroundColor Yellow
            try {
                $wifiProfiles = Get-WifiProfilesViaNetsh
                if ($null -eq $wifiProfiles) {
                    Write-Host "[!] Служба wlansvc не вернула интерфейс или недоступна. Переход к резервному XML-методу..." -ForegroundColor Yellow
                    $useFallback = $true
                }
            } catch {
                Write-Host "[!] Сбой при работе netsh wlan. Переход к резервному XML-методу..." -ForegroundColor Yellow
                $useFallback = $true
            }
        }

        if ($useFallback -or @($wifiProfiles).Count -eq 0) {
            if ($useFallback -or $null -eq $wifiProfiles) {
                Write-Host "[*] Поиск XML-профилей в ProgramData\Microsoft\Wlansvc\Profiles\Interfaces..." -ForegroundColor Yellow
                $xmlProfiles = Get-WifiProfilesViaXmlFallback
                if (@($xmlProfiles).Count -gt 0) {
                    $wifiProfiles = $xmlProfiles
                }
            } else {
                # Если netsh отработал без ошибок, но вернул 0 профилей, на всякий случай проверим XML-кэш
                $xmlProfiles = Get-WifiProfilesViaXmlFallback
                if (@($xmlProfiles).Count -gt 0) {
                    $wifiProfiles = $xmlProfiles
                }
            }
        }

        # 4. Форматированный вывод результатов
        $totalCount = @($wifiProfiles).Count
        if ($totalCount -gt 0) {
            Write-Host "[+] Готово! Найдено профилей Wi-Fi: $totalCount" -ForegroundColor Green
            $wifiProfiles | Format-Table -AutoSize -Wrap -Property @(
                @{ Label = 'Имя сети (SSID)'; Expression = { $_.SSID } },
                @{ Label = 'Тип аутентификации'; Expression = { $_.Authentication } },
                @{ Label = 'Пароль'; Expression = { $_.Password } }
            )
        } else {
            Write-Host "[!] Сохранённые профили Wi-Fi не обнаружены." -ForegroundColor Yellow
        }
    } catch {
        Write-Host "[!] Непредвиденная ошибка выполнения: $($_.Exception.Message)" -ForegroundColor Yellow
    } finally {
        if ($encodingChanged -and $null -ne $origConsoleOut) {
            try {
                [Console]::OutputEncoding = $origConsoleOut
                $OutputEncoding = $origOutputEnc
            } catch {}
        }
    }
}

Invoke-WifiPasswordExtractor
