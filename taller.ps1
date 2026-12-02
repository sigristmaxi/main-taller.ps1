<#
.SYNOPSIS
    Toolkit de Diagnóstico y Optimización para Taller - Windows 11
.DESCRIPTION
    Permite auditar estado de hardware/batería/drivers/sistema y aplicar optimizaciones seguras.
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
# BLOQUE 1: DIAGNÓSTICO (SOLO LECTURA - NO ALTERA EL SISTEMA)
# ==============================================================================
function Invoke-DiagnosticoTaller {
    Clear-Host
    Write-Host "=== INICIANDO DIAGNÓSTICO DE SISTEMA Y HARDWARE ===" -ForegroundColor Cyan

    # 1. Info Básica del Equipo y SO
    try {
        $OS = Get-CimInstance Win32_OperatingSystem
        $CS = Get-CimInstance Win32_ComputerSystem
        Write-Log "Equipo: $($CS.Manufacturer) $($CS.Model) | RAM: $([math]::Round($CS.TotalPhysicalMemory / 1GB, 2)) GB"
        Write-Log "SO: $($OS.Caption) (Compilación $($OS.BuildNumber)) | Último arranque: $($OS.LastBootUpTime)"
    } catch { Write-Log "Error leyendo info del sistema: $_" "ERROR" }

    # 2. Salud de Discos Físicos
    Write-Host "`n--- Estado de Unidades de Almacenamiento ---" -ForegroundColor Yellow
    try {
        Get-PhysicalDisk | Select-Object FriendlyName, MediaType, HealthStatus, OperationalStatus, @{N='SizeGB';E={[math]::Round($_.Size/1GB,0)}} | Format-Table -AutoSize
    } catch { Write-Log "No se pudo consultar Get-PhysicalDisk: $_" "WARN" }

    # 3. Estado de Batería y Reporte HTML
    Write-Host "--- Estado de Batería ---" -ForegroundColor Yellow
    try {
        $Baterias = Get-CimInstance Win32_Battery -ErrorAction SilentlyContinue
        if ($Baterias) {
            foreach ($bat in $Baterias) {
                $EstadoLegible = switch ($bat.BatteryStatus) {
                    1 { "Descargando" }
                    2 { "Conectada a CA / Cargando" }
                    3 { "Completamente cargada" }
                    4 { "Baja" }
                    5 { "Crítica" }
                    default { "Código $($bat.BatteryStatus)" }
                }
                Write-Log "Batería: $($bat.Name) | Carga: $($bat.EstimatedChargeRemaining)% | Estado: $EstadoLegible" "OK"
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

    # 4. Drivers con Falla Real (Presentes y sin CM_PROB_PHANTOM)
    Write-Host "`n--- Dispositivos Presentes con Falla de Driver ---" -ForegroundColor Yellow
    try {
        $FallasDriver = Get-PnpDevice | Where-Object {
            $_.Present -eq $true -and
            $_.ConfigManagerErrorCode -ne 0 -and
            $_.Problem -ne 'CM_PROB_PHANTOM'
        }
        if ($FallasDriver) {
            foreach ($dev in $FallasDriver) {
                $HwId = ($dev.HardwareID | Select-Object -First 1)
                Write-Log "FALLA: $($dev.FriendlyName) | Código: $($dev.ConfigManagerErrorCode) ($($dev.Problem)) | HWID: $HwId" "ERROR"
                if ($HwId) {
                    Write-Host "   -> Buscar en DriverIdentifier: https://www.driveridentifier.com/scan/driver_file_detail.php?inf_file_id=&hardware_id=$([uri]::EscapeDataString($HwId))" -ForegroundColor DarkGray
                }
            }
        } else {
            Write-Log "No hay dispositivos presentes con falla real de driver." "OK"
        }
    } catch { Write-Log "Error consultando dispositivos PnP: $_" "ERROR" }

    # 5. Últimos Errores Críticos / BSOD (Últimos 7 días)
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
    } catch { Write-Log "Sin eventos críticos que mostrar." "OK" }

    Pause
}

# ==============================================================================
# BLOQUE 2: RESPALDO PREVENTIVO (PUNTO DE RESTAURACIÓN + DRIVERS)
# ==============================================================================
function Invoke-RespaldoTaller {
    Clear-Host
    Write-Host "=== CREANDO RESPALDO DE SEGURIDAD ===" -ForegroundColor Cyan

    # 1. Punto de Restauración
    try {
        Write-Log "Habilitando y creando Punto de Restauración..."
        Enable-ComputerRestore -Drive "$env:SystemDrive\" -ErrorAction SilentlyContinue
        Checkpoint-Computer -Description "Respaldo_Taller_$(Get-Date -Format 'yyyyMMdd')" -RestorePointType "MODIFY_SETTINGS"
        Write-Log "Punto de restauración creado exitosamente." "OK"
    } catch {
        Write-Log "No se pudo crear Punto de Restauración (puede haber uno reciente en <24hs): $_" "WARN"
    }

    # 2. Exportar Drivers de Terceros actuales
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

    # 1. DISM + SFC
    try {
        Write-Log "Ejecutando DISM RestoreHealth..."
        DISM.exe /Online /Cleanup-Image /RestoreHealth
        Write-Log "Ejecutando SFC /scannow..."
        sfc.exe /scannow
        Write-Log "Reparación de imagen finalizada." "OK"
    } catch { Write-Log "Error en DISM/SFC: $_" "ERROR" }

    # 2. Limpieza de Temporales y Caché de Windows Update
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
        # 1. Plan de Energía Alto Rendimiento
        Write-Log "Configurando plan de energía en Alto Rendimiento..."
        powercfg.exe /setactive 8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c

        # 2. Desactivar hibernación e inicio rápido
        Write-Log "Desactivando hibernación e inicio rápido..."
        powercfg.exe /hibernate off

        # 3. Optimización visual
        Write-Log "Aplicando ajustes visuales de respuesta rápida..."
        Set-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\VisualEffects" -Name "VisualFXSetting" -Value 2 -ErrorAction SilentlyContinue

        # 4. Limitar aplicaciones en segundo plano globales
        Write-Log "Limitando apps en segundo plano innecesarias..."
        $BgPath = "HKCU:\Software\Microsoft\Windows\CurrentVersion\BackgroundAccessApplications"
        if (-not (Test-Path $BgPath)) {
            New-Item -Path $BgPath -Force | Out-Null
        }
        Set-ItemProperty -Path $BgPath -Name "GlobalUserDisabled" -Value 1

        # 5. Vaciar caché DNS
        Write-Log "Limpiando caché DNS..."
        Clear-DnsClientCache

        Write-Log "Optimización aplicada. Se recomienda reiniciar el equipo." "OK"
    } catch {
        Write-Log "Error aplicando optimizaciones: $_" "ERROR"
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
        Write-Host "  [1] Diagnóstico Completo (Discos, Batería, Drivers, BSOD) [Solo Lectura]" -ForegroundColor Green
        Write-Host "  [2] Crear Punto de Restauración + Respaldo de Drivers" -ForegroundColor Yellow
        Write-Host "  [3] Reparar Sistema (DISM + SFC) y Limpiar Temporales" -ForegroundColor Cyan
        Write-Host "  [4] Aplicar Optimización Segura (Energía, RAM, Visual)" -ForegroundColor Cyan
        Write-Host "  [5] Ejecutar TODO en secuencia (2 -> 1 -> 3 -> 4)" -ForegroundColor Magenta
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
            '0' { Write-Host "Saliendo..." -ForegroundColor Gray }
            Default { Write-Host "Opción inválida." -ForegroundColor Red; Start-Sleep -Seconds 1 }
        }
    } while ($Opcion -ne '0')
}

# Arrancar menú
Show-Menu
