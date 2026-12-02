<#
.SYNOPSIS
    Toolkit de Diagnóstico y Optimización para Taller - Windows 11
.DESCRIPTION
    Permite auditar estado de red/hardware/batería/drivers/procesos/sistema, generar reporte HTML
    con Hardware IDs para Driver Identifier, ejecutar análisis de Defender, restablecer red
    y aplicar optimizaciones seguras.
    Requiere PowerShell 5.1+ o 7+ con privilegios de Administrador.
#>

#Requires -RunAsAdministrator
$ErrorActionPreference = 'Stop'

# Configuración de Log en taller
$LogDir = "$env:SystemDrive\TallerLogs"
if (-not (Test-Path $LogDir)) { New-Item -Path $LogDir -ItemType Directory -Force | Out-Null }
$LogFile = "$LogDir\Log_$(Get-Date -Format 'yyyyMMdd_HHmmss').txt"

function Write-Log {
    param([string]$Mensaje, [string]$Nivel = "INFO")
    $Linea = "[$(Get-Date -Format 'HH:mm:ss')] [$Nivel] $Mensaje"
    Add-Content -Path $LogFile -Value $Linea
    switch ($Nivel) {
        "OK"    { Write-Host $Linea -ForegroundColor Green }
        "WARN"  { Write-Host $Linea -ForegroundColor Yellow }
        "ERROR" { Write-Host $Linea -ForegroundColor Red }
        default { Write-Host $Linea -ForegroundColor Cyan }
    }
}

# ==============================================================================
# FUNCIÓN AUXILIAR: REPORTE HTML DE DRIVERS CON FALLA (DRIVER IDENTIFIER)
# ==============================================================================
function Export-ReporteDriversFallaHtml {
    param(
        [Parameter(Mandatory = $true)]
        [array]$DispositivosConFalla,
        [string]$EquipoInfo = "Equipo Windows 11"
    )

    $RutaHtml = "$LogDir\DriversFalla_$(Get-Date -Format 'yyyyMMdd_HHmmss').html"
    $Firmados = Get-CimInstance Win32_PnPSignedDriver -ErrorAction SilentlyContinue

    $FilasHtml = foreach ($dev in $DispositivosConFalla) {
        $HwId = ($dev.HardwareID | Select-Object -First 1)
        $InfoDriver = $Firmados | Where-Object { $_.DeviceID -eq $dev.InstanceId } | Select-Object -First 1

        $VersionDriver = if ($InfoDriver -and $InfoDriver.DriverVersion) { $InfoDriver.DriverVersion } else { "Sin driver / N/D" }
        $FechaDriver   = if ($InfoDriver -and $InfoDriver.DriverDate) {
            try { ([Management.ManagementDateTimeConverter]::ToDateTime($InfoDriver.DriverDate)).ToString("yyyy-MM-dd") } catch { "N/D" }
        } else { "N/D" }

        $NombreEsc = [System.Net.WebUtility]::HtmlEncode($dev.FriendlyName)
        $ClaseEsc  = [System.Net.WebUtility]::HtmlEncode($dev.Class)
        $ProbEsc   = [System.Net.WebUtility]::HtmlEncode("$($dev.ConfigManagerErrorCode) ($($dev.Problem))")
        $HwIdEsc   = [System.Net.WebUtility]::HtmlEncode($HwId)
        $VerEsc    = [System.Net.WebUtility]::HtmlEncode($VersionDriver)
        $FechaEsc  = [System.Net.WebUtility]::HtmlEncode($FechaDriver)

        if ($HwId) {
            $UrlDI = "https://www.driveridentifier.com/scan/driver_file_detail.php?inf_file_id=&hardware_id=$([uri]::EscapeDataString($HwId))"
            $EnlaceHtml = "<a href=`"$UrlDI`" target=`"_blank`" rel=`"noopener noreferrer`">Buscar HWID</a>"
        } else {
            $EnlaceHtml = "Sin HWID"
        }

        "<tr><td>$NombreEsc</td><td>$ClaseEsc</td><td>$ProbEsc</td><td><code>$HwIdEsc</code></td><td>$VerEsc</td><td>$FechaEsc</td><td>$EnlaceHtml</td></tr>"
    }

    $TablaFilas = ($FilasHtml -join "`n")
    $EquipoEsc  = [System.Net.WebUtility]::HtmlEncode($EquipoInfo)
    $FechaGen   = Get-Date -Format "yyyy-MM-dd HH:mm:ss"

    $HtmlDoc = @"
<!DOCTYPE html>
<html lang="es">
<head>
<meta charset="UTF-8">
<title>Reporte de Drivers con Falla - Taller</title>
<style>
  body { font-family: Segoe UI, Arial, sans-serif; margin: 24px; background: #12151c; color: #e6edf3; }
  h1 { margin: 0 0 8px 0; font-size: 20px; color: #58a6ff; }
  .meta { color: #9da7b3; font-size: 13px; margin-bottom: 18px; }
  table { width: 100%; border-collapse: collapse; background: #1b202b; font-size: 13px; }
  th, td { border: 1px solid #2d3546; padding: 8px 10px; text-align: left; }
  th { background: #242b3a; color: #f0f6fc; }
  code { background: #0d1117; padding: 2px 6px; border-radius: 4px; color: #79c0ff; }
  a { color: #58a6ff; text-decoration: none; font-weight: 600; }
  a:hover { text-decoration: underline; }
  .nota { margin-top: 14px; font-size: 12px; color: #d29922; }
</style>
</head>
<body>
  <h1>Reporte de Dispositivos Presentes con Falla de Driver</h1>
  <div class="meta">$EquipoEsc | Generado: $FechaGen</div>
  <table>
    <thead>
      <tr>
        <th>Dispositivo</th>
        <th>Clase</th>
        <th>Código / Problema</th>
        <th>Hardware ID Principal</th>
        <th>Versión Actual</th>
        <th>Fecha Driver</th>
        <th>Driver Identifier</th>
      </tr>
    </thead>
    <tbody>
      $TablaFilas
    </tbody>
  </table>
  <div class="nota">Nota: El enlace abre la búsqueda por Hardware ID en Driver Identifier; la descarga final del paquete requiere intervención manual en el navegador.</div>
</body>
</html>
"@

    Set-Content -Path $RutaHtml -Value $HtmlDoc -Encoding UTF8
    return $RutaHtml
}

# ==============================================================================
# BLOQUE 1: DIAGNÓSTICO (SOLO LECTURA - NO ALTERA EL SISTEMA)
# ==============================================================================
function Invoke-DiagnosticoTaller {
    Clear-Host
    Write-Host "=== INICIANDO DIAGNÓSTICO DE SISTEMA, RED Y HARDWARE ===" -ForegroundColor Cyan

    $EquipoResumen = "Equipo Windows 11"

    # 1. Info Básica del Equipo, SO y Carga/Temperatura CPU
    try {
        $OS  = Get-CimInstance Win32_OperatingSystem
        $CS  = Get-CimInstance Win32_ComputerSystem
        $Cpu = Get-CimInstance Win32_Processor | Select-Object -First 1
        $EquipoResumen = "$($CS.Manufacturer) $($CS.Model) | RAM: $([math]::Round($CS.TotalPhysicalMemory / 1GB, 2)) GB | $($OS.Caption) (Build $($OS.BuildNumber))"
        Write-Log "Equipo: $($CS.Manufacturer) $($CS.Model) | RAM: $([math]::Round($CS.TotalPhysicalMemory / 1GB, 2)) GB"
        Write-Log "SO: $($OS.Caption) (Compilación $($OS.BuildNumber)) | Último arranque: $($OS.LastBootUpTime)"
        if ($Cpu) {
            Write-Log "CPU: $($Cpu.Name) | Carga actual: $($Cpu.LoadPercentage)%"
        }
    } catch { Write-Log "Error leyendo info del sistema/CPU: $_" "ERROR" }

    try {
        $Zonas = Get-CimInstance -Namespace "root\wmi" -ClassName "MSAcpi_ThermalZoneTemperature" -ErrorAction SilentlyContinue
        if ($Zonas) {
            foreach ($z in $Zonas) {
                $TempC = [math]::Round((($z.CurrentTemperature / 10) - 273.15), 1)
                if ($TempC -gt 0 -and $TempC -lt 130) {
                    $NivelTemp = if ($TempC -ge 85) { "WARN" } else { "OK" }
                    Write-Log "Sensor térmico ($($z.InstanceName)): $TempC °C" $NivelTemp
                }
            }
        } else {
            Write-Log "Sensores térmicos ACPI no expuestos por firmware/driver." "WARN"
        }
    } catch { Write-Log "No se pudo consultar temperatura térmica: $_" "WARN" }

    # 2. Salud de Discos Físicos y Espacio Libre
    Write-Host "`n--- Estado de Unidades de Almacenamiento y Espacio ---" -ForegroundColor Yellow
    try {
        Get-PhysicalDisk | Select-Object FriendlyName, MediaType, HealthStatus, OperationalStatus, @{N='SizeGB';E={[math]::Round($_.Size/1GB,0)}} | Format-Table -AutoSize
        Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3" | Select-Object DeviceID, VolumeName, @{N='LibreGB';E={[math]::Round($_.FreeSpace/1GB,1)}}, @{N='TotalGB';E={[math]::Round($_.Size/1GB,1)}} | Format-Table -AutoSize
    } catch { Write-Log "No se pudo consultar discos/volúmenes: $_" "WARN" }

    # 3. Estado de Red, IP/DNS y Conectividad
    Write-Host "--- Estado de Red y Conectividad ---" -ForegroundColor Yellow
    try {
        $AdaptersUp = Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq 'Up' }
        if ($AdaptersUp) {
            foreach ($ad in $AdaptersUp) {
                $IpInfo = Get-NetIPAddress -InterfaceIndex $ad.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | Select-Object -First 1
                $GwInfo = (Get-NetRoute -InterfaceIndex $ad.ifIndex -DestinationPrefix "0.0.0.0/0" -ErrorAction SilentlyContinue | Select-Object -First 1).NextHop
                $DnsInfo = ((Get-DnsClientServerAddress -InterfaceIndex $ad.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses) -join ", "
                Write-Log "Adaptador activo: $($ad.Name) ($($ad.InterfaceDescription)) | IP: $($IpInfo.IPAddress) | GW: $GwInfo | DNS: $DnsInfo" "OK"
            }

            foreach ($destino in @("1.1.1.1", "8.8.8.8")) {
                $Ping = Test-Connection -ComputerName $destino -Count 2 -ErrorAction SilentlyContinue
                if ($Ping) {
                    $AvgMs = [math]::Round((($Ping | Measure-Object -Property ResponseTime -Average).Average), 1)
                    Write-Log "Conectividad hacia $destino : OK (latencia promedio ${AvgMs} ms)" "OK"
                } else {
                    Write-Log "Sin respuesta ICMP hacia $destino (posible sin internet o ICMP bloqueado)." "WARN"
                }
            }
        } else {
            Write-Log "No hay adaptadores de red activos (Status = Up)." "WARN"
        }
    } catch { Write-Log "Error diagnosticando red: $_" "WARN" }

    # 4. Estado de Batería, Desgaste Real y Reporte HTML
    Write-Host "`n--- Estado de Batería ---" -ForegroundColor Yellow
    try {
        $Baterias = Get-CimInstance Win32_Battery -ErrorAction SilentlyContinue
        if ($Baterias) {
            $StaticBat = Get-CimInstance -Namespace "root\wmi" -ClassName "BatteryStaticData" -ErrorAction SilentlyContinue
            $FullBat   = Get-CimInstance -Namespace "root\wmi" -ClassName "BatteryFullChargedCapacity" -ErrorAction SilentlyContinue

            $SaludTexto = ""
            if ($StaticBat -and $FullBat) {
                $s = ($StaticBat | Select-Object -First 1).DesignedCapacity
                $f = ($FullBat | Select-Object -First 1).FullChargedCapacity
                if ($s -gt 0 -and $f -gt 0) {
                    $SaludPct = [math]::Round(($f / $s) * 100, 1)
                    $SaludTexto = " | Salud estimada: $SaludPct% ($f / $s mWh)"
                }
            }

            foreach ($bat in $Baterias) {
                $EstadoLegible = switch ($bat.BatteryStatus) {
                    1 { "Descargando" }
                    2 { "Conectada a CA / Cargando" }
                    3 { "Completamente cargada" }
                    4 { "Baja" }
                    5 { "Crítica" }
                    default { "Código $($bat.BatteryStatus)" }
                }
                Write-Log "Batería: $($bat.Name) | Carga: $($bat.EstimatedChargeRemaining)% | Estado: $EstadoLegible$SaludTexto" "OK"
            }

            $ReporteBat = "$LogDir\BatteryReport_$(Get-Date -Format 'yyyyMMdd_HHmmss').html"
            powercfg.exe /batteryreport /output "$ReporteBat" | Out-Null
            if (Test-Path $ReporteBat) {
                Write-Log "Reporte detallado guardado en: $ReporteBat" "OK"
            }
        } else {
            Write-Log "No se detectó batería instalada (equipo de escritorio o sin batería)." "WARN"
        }
    } catch { Write-Log "Error consultando batería: $_" "WARN" }

    # 5. Estado de Seguridad / Defender y Detecciones Activas
    Write-Host "--- Estado de Windows Defender ---" -ForegroundColor Yellow
    try {
        $MpStatus = Get-MpComputerStatus -ErrorAction SilentlyContinue
        if ($MpStatus) {
            $NivelDef = if ($MpStatus.RealTimeProtectionEnabled) { "OK" } else { "WARN" }
            Write-Log "Defender RTP: $($MpStatus.RealTimeProtectionEnabled) | Definiciones: $($MpStatus.AntivirusSignatureVersion) (Última act.: $($MpStatus.AntivirusSignatureLastUpdated))" $NivelDef
        }
        $Amenazas = Get-MpThreatDetection -ErrorAction SilentlyContinue | Where-Object { $_.ThreatStatusID -in 1, 2 }
        if ($Amenazas) {
            foreach ($am in $Amenazas) {
                Write-Log "Amenaza registrada: $($am.ThreatName) | Ruta: $($am.Resources)" "WARN"
            }
        } else {
            Write-Log "Sin detecciones activas recientes en Defender." "OK"
        }
    } catch { Write-Log "No se pudo consultar estado de Defender: $_" "WARN" }

    # 6. Procesos Activos desde Temp o AppData (Filtrando rutas comunes de AppData)
    Write-Host "`n--- Procesos en Temp o AppData (Sin Rutas Comunes) ---" -ForegroundColor Yellow
    try {
        $RutasComunesAppData = @(
            '\\AppData\\Local\\Google\\Chrome\\',
            '\\AppData\\Local\\Microsoft\\Edge\\',
            '\\AppData\\Local\\Discord\\',
            '\\AppData\\Roaming\\discord\\',
            '\\AppData\\Local\\Microsoft\\OneDrive\\',
            '\\AppData\\Local\\Microsoft\\Teams\\',
            '\\AppData\\Local\\Programs\\Microsoft VS Code\\',
            '\\AppData\\Roaming\\Spotify\\'
        )

        $ProcsSospechosos = Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object {
            if (-not $_.ExecutablePath) { return $false }
            $ruta = $_.ExecutablePath
            $esTemp = $ruta -match '\\Temp\\'
            $esAppDataRaro = $false
            if ($ruta -match '\\AppData\\') {
                $esComun = $false
                foreach ($comun in $RutasComunesAppData) {
                    if ($ruta -like "*$comun*") {
                        $esComun = $true
                        break
                    }
                }
                if (-not $esComun) { $esAppDataRaro = $true }
            }
            return ($esTemp -or $esAppDataRaro)
        } | Select-Object Name, ProcessId, ExecutablePath

        if ($ProcsSospechosos) {
            $ProcsSospechosos | Format-Table Name, ProcessId, ExecutablePath -AutoSize
            Write-Log "Se detectaron $($ProcsSospechosos.Count) proceso(s) en Temp o rutas AppData poco comunes." "WARN"
        } else {
            Write-Log "No hay procesos activos en Temp o rutas AppData fuera de lo común." "OK"
        }
    } catch { Write-Log "Error revisando rutas de procesos: $_" "WARN" }

    # 7. Drivers con Falla Real (Presentes y sin CM_PROB_PHANTOM) + Reporte HTML
    Write-Host "`n--- Dispositivos Presentes con Falla de Driver ---" -ForegroundColor Yellow
    try {
        $FallasDriver = @(Get-PnpDevice | Where-Object {
            $_.Present -eq $true -and
            $_.ConfigManagerErrorCode -ne 0 -and
            $_.Problem -ne 'CM_PROB_PHANTOM'
        })
        if ($FallasDriver.Count -gt 0) {
            foreach ($dev in $FallasDriver) {
                $HwId = ($dev.HardwareID | Select-Object -First 1)
                Write-Log "FALLA: $($dev.FriendlyName) | Código: $($dev.ConfigManagerErrorCode) ($($dev.Problem)) | HWID: $HwId" "ERROR"
                if ($HwId) {
                    Write-Host "   -> Buscar en DriverIdentifier: https://www.driveridentifier.com/scan/driver_file_detail.php?inf_file_id=&hardware_id=$([uri]::EscapeDataString($HwId))" -ForegroundColor DarkGray
                }
            }
            $RutaHtmlDrivers = Export-ReporteDriversFallaHtml -DispositivosConFalla $FallasDriver -EquipoInfo $EquipoResumen
            Write-Log "Reporte HTML de drivers con falla generado en: $RutaHtmlDrivers" "OK"
        } else {
            Write-Log "No hay dispositivos presentes con falla real de driver." "OK"
        }
    } catch { Write-Log "Error consultando dispositivos PnP: $_" "ERROR" }

    # 8. Últimos Errores Críticos / BSOD y Minidumps (Últimos 7 días)
    Write-Host "`n--- Eventos Críticos (Kernel-Power / BugCheck - Últimos 7 días) ---" -ForegroundColor Yellow
    try {
        $Eventos = Get-WinEvent -FilterHashtable @{
            LogName   = 'System'
            Level     = 1 # Crítico
            StartTime = (Get-Date).AddDays(-7)
        } -ErrorAction SilentlyContinue | Select-Object -First 5 TimeCreated, Id, ProviderName

        if ($Eventos) {
            $Eventos | Format-Table TimeCreated, Id, ProviderName -AutoSize
            Write-Log "Se encontraron eventos críticos recientes. Revisar visor o minidumps." "WARN"
        } else {
            Write-Log "Sin apagados inesperados ni BSOD registrados en los últimos 7 días." "OK"
        }

        $MinidumpDir = "$env:windir\Minidump"
        if (Test-Path $MinidumpDir) {
            $Dumps = Get-ChildItem -Path $MinidumpDir -Filter "*.dmp" -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending
            if ($Dumps) {
                Write-Log "Minidumps encontrados ($($Dumps.Count)). Último: $($Dumps[0].Name) ($($Dumps[0].LastWriteTime))" "WARN"
            }
        }
    } catch { Write-Log "Sin eventos críticos que mostrar." "OK" }

    Pause
}

# ==============================================================================
# BLOQUE 2: RESPALDO PREVENTIVO (PUNTO DE RESTAURACIÓN + DRIVERS)
# ==============================================================================
function Invoke-RespaldoTaller {
    Clear-Host
    Write-Host "=== CREANDO RESPALDO DE SEGURIDAD ===" -ForegroundColor Cyan

    try {
        Write-Log "Habilitando y creando Punto de Restauración..."
        Enable-ComputerRestore -Drive "$env:SystemDrive\" -ErrorAction SilentlyContinue
        Checkpoint-Computer -Description "Respaldo_Taller_$(Get-Date -Format 'yyyyMMdd')" -RestorePointType "MODIFY_SETTINGS"
        Write-Log "Punto de restauración creado exitosamente." "OK"
    } catch {
        Write-Log "No se pudo crear Punto de Restauración (puede haber uno reciente en <24hs): $_" "WARN"
    }

    $DriverBackupPath = "$LogDir\DriversBackup_$(Get-Date -Format 'yyyyMMdd')"
    try {
        Write-Log "Exportando drivers actuales a $DriverBackupPath..."
        New-Item -Path $DriverBackupPath -ItemType Directory -Force | Out-Null
        Export-WindowsDriver -Online -Destination $DriverBackupPath | Out-Null
        Write-Log "Drivers respaldados correctamente." "OK"
    } catch {
        Write-Log "Error al exportar drivers: $_" "ERROR"
    }

    Pause
}

# ==============================================================================
# BLOQUE 3: REPARACIÓN DE IMAGEN Y LIMPIEZA SEGURA
# ==============================================================================
function Invoke-ReparacionYLimpieza {
    Clear-Host
    Write-Host "=== REPARACIÓN DE ARCHIVOS DE SISTEMA Y LIMPIEZA ===" -ForegroundColor Cyan
    Write-Host "AVISO: Este proceso puede demorar varios minutos según el disco." -ForegroundColor Yellow

    try {
        Write-Log "Ejecutando DISM RestoreHealth..."
        DISM.exe /Online /Cleanup-Image /RestoreHealth
        Write-Log "Ejecutando SFC /scannow..."
        sfc.exe /scannow
        Write-Log "Reparación de imagen finalizada." "OK"
    } catch { Write-Log "Error en DISM/SFC: $_" "ERROR" }

    try {
        Write-Log "Limpiando archivos temporales y caché de actualizaciones..."
        Stop-Service -Name wuauserv, bits -Force -ErrorAction SilentlyContinue
        Remove-Item -Path "$env:TEMP\*", "$env:windir\Temp\*", "$env:windir\SoftwareDistribution\Download\*" -Recurse -Force -ErrorAction SilentlyContinue
        Start-Service -Name wuauserv, bits -ErrorAction SilentlyContinue
        Write-Log "Limpieza de temporales completada." "OK"
    } catch { Write-Log "Algunos archivos estaban en uso durante la limpieza." "WARN" }

    Pause
}

# ==============================================================================
# BLOQUE 4: OPTIMIZACIÓN SEGURA PARA WINDOWS 11
# ==============================================================================
function Invoke-OptimizacionSegura {
    Clear-Host
    Write-Host "=== OPTIMIZACIÓN DE RENDIMIENTO (MODO SEGURO) ===" -ForegroundColor Cyan
    Write-Host "Nota: Mantiene intactos Windows Defender, Windows Update y Microsoft Store.`n" -ForegroundColor DarkGray

    try {
        Write-Log "Configurando plan de energía en Alto Rendimiento..."
        powercfg.exe /setactive 8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c

        Write-Log "Desactivando hibernación e inicio rápido..."
        powercfg.exe /hibernate off

        Write-Log "Aplicando ajustes visuales de respuesta rápida..."
        Set-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\VisualEffects" -Name "VisualFXSetting" -Value 2 -ErrorAction SilentlyContinue

        Write-Log "Limitando apps en segundo plano innecesarias..."
        $BgPath = "HKCU:\Software\Microsoft\Windows\CurrentVersion\BackgroundAccessApplications"
        if (-not (Test-Path $BgPath)) {
            New-Item -Path $BgPath -Force | Out-Null
        }
        Set-ItemProperty -Path $BgPath -Name "GlobalUserDisabled" -Value 1

        Write-Log "Limpiando caché DNS..."
        Clear-DnsClientCache

        Write-Log "Optimización aplicada. Se recomienda reiniciar el equipo." "OK"
    } catch {
        Write-Log "Error aplicando optimizaciones: $_" "ERROR"
    }

    Pause
}

# ==============================================================================
# BLOQUE 5: RESTABLECER RED Y WINSOCK
# ==============================================================================
function Invoke-RestablecerRed {
    Clear-Host
    Write-Host "=== RESTABLECER PILA DE RED Y WINSOCK ===" -ForegroundColor Cyan
    Write-Host "AVISO: Requiere reiniciar el equipo para aplicar por completo.`n" -ForegroundColor Yellow

    try {
        Write-Log "Limpiando caché DNS..."
        Clear-DnsClientCache

        Write-Log "Restableciendo Winsock..."
        netsh.exe winsock reset | Out-Null

        Write-Log "Restableciendo configuración IPv4 / IPv6..."
        netsh.exe int ip reset | Out-Null

        Write-Log "Red restablecida. Reiniciá el equipo para completar." "OK"
    } catch {
        Write-Log "Error al restablecer la red: $_" "ERROR"
    }

    Pause
}

# ==============================================================================
# BLOQUE 6: ANÁLISIS RÁPIDO DE MALWARE (WINDOWS DEFENDER)
# ==============================================================================
function Invoke-EscaneoDefender {
    Clear-Host
    Write-Host "=== ANÁLISIS RÁPIDO CON WINDOWS DEFENDER ===" -ForegroundColor Cyan
    Write-Host "AVISO: Actualiza firmas (si hay red) y ejecuta análisis rápido.`n" -ForegroundColor Yellow

    try {
        Write-Log "Actualizando definiciones de seguridad..."
        Update-MpSignature -ErrorAction SilentlyContinue

        Write-Log "Iniciando análisis rápido (QuickScan)..."
        Start-MpScan -ScanType QuickScan

        $Amenazas = Get-MpThreatDetection -ErrorAction SilentlyContinue | Where-Object { $_.ThreatStatusID -in 1, 2 }
        if ($Amenazas) {
            foreach ($am in $Amenazas) {
                Write-Log "Amenaza detectada: $($am.ThreatName) | Ruta: $($am.Resources)" "ERROR"
            }
        } else {
            Write-Log "Análisis rápido finalizado sin amenazas activas detectadas." "OK"
        }
    } catch {
        Write-Log "Error durante el análisis de Defender: $_" "ERROR"
    }

    Pause
}

# ==============================================================================
# MENÚ PRINCIPAL INTERACTIVO
# ==============================================================================
function Show-Menu {
    do {
        Clear-Host
        Write-Host "==========================================================" -ForegroundColor Cyan
        Write-Host "       MS SOLUCIONES INFORMÁTICAS - TOOLKIT TALLER        " -ForegroundColor White
        Write-Host "==========================================================" -ForegroundColor Cyan
        Write-Host " Logs guardados en: $LogDir" -ForegroundColor DarkGray
        Write-Host ""
        Write-Host "  [1] Diagnóstico Completo (Red, CPU, Discos, Batería, Drivers, BSOD)" -ForegroundColor Green
        Write-Host "  [2] Crear Punto de Restauración + Respaldo de Drivers" -ForegroundColor Yellow
        Write-Host "  [3] Reparar Sistema (DISM + SFC) y Limpiar Temporales" -ForegroundColor Cyan
        Write-Host "  [4] Aplicar Optimización Segura (Energía, RAM, Visual)" -ForegroundColor Cyan
        Write-Host "  [5] Ejecutar TODO en secuencia (2 -> 1 -> 3 -> 4)" -ForegroundColor Magenta
        Write-Host "  [6] Restablecer Red y Winsock (Requiere reinicio)" -ForegroundColor Yellow
        Write-Host "  [7] Análisis Rápido de Malware (Windows Defender)" -ForegroundColor Green
        Write-Host "  [0] Salir" -ForegroundColor Red
        Write-Host ""
        $Opcion = Read-Host "Seleccioná una opción"

        switch ($Opcion) {
            '1' { Invoke-DiagnosticoTaller }
            '2' { Invoke-RespaldoTaller }
            '3' { Invoke-ReparacionYLimpieza }
            '4' { Invoke-OptimizacionSegura }
            '5' {
                Invoke-RespaldoTaller
                Invoke-DiagnosticoTaller
                Invoke-ReparacionYLimpieza
                Invoke-OptimizacionSegura
            }
            '6' { Invoke-RestablecerRed }
            '7' { Invoke-EscaneoDefender }
            '0' { Write-Host "Saliendo..." -ForegroundColor Gray }
            Default { Write-Host "Opción inválida." -ForegroundColor Red; Start-Sleep -Seconds 1 }
        }
    } while ($Opcion -ne '0')
}

# Arrancar menú
Show-Menu
