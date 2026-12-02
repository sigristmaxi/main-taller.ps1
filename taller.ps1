<#
.SYNOPSIS
    Toolkit de Diagnóstico y Optimización para Taller - Windows 11
.DESCRIPTION
    Permite auditar estado de red/hardware/batería/drivers/procesos/consumo/servicios/inicio/programas/sistema,
    generar reportes HTML (unificado por máquina y de Hardware IDs para Driver Identifier),
    ejecutar análisis de Defender, restablecer red y aplicar optimizaciones seguras.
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

function Convert-ToHtmlEncoded {
    param([string]$Texto)
    return [System.Net.WebUtility]::HtmlEncode($Texto)
}

function Get-NombreSeguroArchivo {
    param([string]$Texto)
    $Limpio = ($Texto -replace '[^a-zA-Z0-9_-]', '_').Trim('_')
    if ([string]::IsNullOrWhiteSpace($Limpio)) { return "Equipo" }
    return $Limpio.Substring(0, [Math]::Min($Limpio.Length, 40))
}

function Get-ProgramasInstaladosTaller {
    param([int]$LimiteConsola = 40)

    $RutasRegistro = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*',
        'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'
    )

    $Programas = foreach ($ruta in $RutasRegistro) {
        if (-not (Test-Path $ruta)) { continue }
        Get-ItemProperty -Path $ruta -ErrorAction SilentlyContinue | Where-Object {
            $_.DisplayName -and ($_.SystemComponent -ne 1)
        } | ForEach-Object {
            $FechaFmt = ""
            if ($_.InstallDate -match '^\d{8}$') {
                $FechaFmt = "$($_.InstallDate.Substring(0,4))-$($_.InstallDate.Substring(4,2))-$($_.InstallDate.Substring(6,2))"
            } elseif ($_.InstallDate) {
                $FechaFmt = $_.InstallDate
            }

            [PSCustomObject]@{
                Nombre     = $_.DisplayName.Trim()
                Version    = if ($_.DisplayVersion) { $_.DisplayVersion } else { "N/D" }
                Fabricante = if ($_.Publisher) { $_.Publisher } else { "N/D" }
                Instalado  = if ($FechaFmt) { $FechaFmt } else { "N/D" }
            }
        }
    }

    $Deduplicados = @($Programas | Group-Object -Property {
        $n = $_.Nombre.ToLower() -replace '\bversi[oó]n\b', '' -replace '\((64|32)[- ]?bit\)', '' -replace '\s+', ' '
        "$($n.Trim())|$($_.Version.ToLower().Trim())"
    } | ForEach-Object {
        $_.Group | Sort-Object { if ($_.Instalado -ne "N/D") { 0 } else { 1 } } | Select-Object -First 1
    })

    $Ordenados = @($Deduplicados | Sort-Object Nombre)
    return @{
        Total   = $Ordenados.Count
        Consola = @($Ordenados | Select-Object -First $LimiteConsola)
        Todos   = $Ordenados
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

        $NombreEsc = Convert-ToHtmlEncoded $dev.FriendlyName
        $ClaseEsc  = Convert-ToHtmlEncoded $dev.Class
        $ProbEsc   = Convert-ToHtmlEncoded "$($dev.ConfigManagerErrorCode) ($($dev.Problem))"
        $HwIdEsc   = Convert-ToHtmlEncoded $HwId
        $VerEsc    = Convert-ToHtmlEncoded $VersionDriver
        $FechaEsc  = Convert-ToHtmlEncoded $FechaDriver

        if ($HwId) {
            $UrlDI = "https://www.driveridentifier.com/scan/driver_file_detail.php?inf_file_id=&hardware_id=$([uri]::EscapeDataString($HwId))"
            $EnlaceHtml = "<a class=`"btn-link`" href=`"$UrlDI`" target=`"_blank`" rel=`"noopener noreferrer`">Buscar HWID</a>"
        } else {
            $EnlaceHtml = "<span class=`"badge badge-warn`">Sin HWID</span>"
        }

        "<tr><td><strong>$NombreEsc</strong></td><td>$ClaseEsc</td><td><span class=`"badge badge-err`">$ProbEsc</span></td><td><code>$HwIdEsc</code></td><td>$VerEsc</td><td>$FechaEsc</td><td>$EnlaceHtml</td></tr>"
    }

    $TablaFilas = ($FilasHtml -join "`n")
    $EquipoEsc  = Convert-ToHtmlEncoded $EquipoInfo
    $FechaGen   = Get-Date -Format "yyyy-MM-dd HH:mm:ss"

    $HtmlDoc = @"
<!DOCTYPE html>
<html lang="es">
<head>
<meta charset="UTF-8">
<title>Drivers con Falla - MS Soluciones Informáticas</title>
<style>
  :root { --bg: #0b0f17; --card: #131926; --card2: #192234; --border: #263248; --text: #e6edf3; --muted: #93a1b5; --accent: #38bdf8; --err-bg: rgba(239,68,68,.16); --err-tx: #f87171; --warn-bg: rgba(245,158,11,.16); --warn-tx: #fbbf24; }
  * { box-sizing: border-box; }
  body { font-family: 'Segoe UI', system-ui, sans-serif; margin: 0; padding: 28px; background: var(--bg); color: var(--text); }
  .wrap { max-width: 1240px; margin: 0 auto; }
  .header { display: flex; justify-content: space-between; align-items: center; background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 18px 22px; margin-bottom: 20px; }
  .brand { font-size: 11px; letter-spacing: 1.4px; text-transform: uppercase; color: var(--accent); font-weight: 700; margin-bottom: 4px; }
  h1 { margin: 0; font-size: 20px; }
  .meta { color: var(--muted); font-size: 13px; margin-top: 4px; }
  table { width: 100%; border-collapse: collapse; background: var(--card); border: 1px solid var(--border); border-radius: 12px; overflow: hidden; font-size: 13px; }
  th, td { border-bottom: 1px solid var(--border); padding: 10px 12px; text-align: left; }
  th { background: var(--card2); color: #f8fafc; font-weight: 600; }
  tr:last-child td { border-bottom: none; }
  code { background: #090d14; border: 1px solid #1e293b; padding: 3px 7px; border-radius: 6px; color: #7dd3fc; font-size: 12px; }
  .badge { display: inline-block; padding: 3px 8px; border-radius: 999px; font-size: 11px; font-weight: 700; }
  .badge-err { background: var(--err-bg); color: var(--err-tx); border: 1px solid rgba(239,68,68,.35); }
  .badge-warn { background: var(--warn-bg); color: var(--warn-tx); border: 1px solid rgba(245,158,11,.35); }
  .btn-link { display: inline-block; padding: 5px 10px; border-radius: 6px; background: rgba(56,189,248,.14); color: var(--accent); border: 1px solid rgba(56,189,248,.35); text-decoration: none; font-weight: 600; font-size: 12px; }
  .btn-link:hover { background: rgba(56,189,248,.24); }
  .nota { margin-top: 14px; font-size: 12px; color: var(--warn-tx); }
</style>
</head>
<body>
<div class="wrap">
  <div class="header">
    <div>
      <div class="brand">MS Soluciones Informáticas · Taller</div>
      <h1>Dispositivos Presentes con Falla de Driver</h1>
      <div class="meta">$EquipoEsc · Generado: $FechaGen</div>
    </div>
  </div>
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
</div>
</body>
</html>
"@

    Set-Content -Path $RutaHtml -Value $HtmlDoc -Encoding UTF8
    return $RutaHtml
}

# ==============================================================================
# FUNCIÓN AUXILIAR: REPORTE HTML UNIFICADO POR MÁQUINA (VISUAL TARJETAS)
# ==============================================================================
function Export-DiagnosticoUnificadoHtml {
    param(
        [string]$EtiquetaEquipo,
        [hashtable]$Datos
    )

    $NombreMaquina = Get-NombreSeguroArchivo -Texto $EtiquetaEquipo
    $Stamp         = Get-Date -Format 'yyyyMMdd_HHmmss'
    $RutaHtml      = "$LogDir\DiagnosticoCompleto_${NombreMaquina}_${Stamp}.html"
    $FechaGen      = Get-Date -Format "yyyy-MM-dd HH:mm:ss"

    $ResumenEsc = Convert-ToHtmlEncoded $Datos.ResumenEquipo
    $BiosEsc    = Convert-ToHtmlEncoded $Datos.BiosInfo
    $CpuEsc     = Convert-ToHtmlEncoded $Datos.CpuInfo
    $RamEsc     = Convert-ToHtmlEncoded $Datos.RamInfo
    $LicEsc     = Convert-ToHtmlEncoded $Datos.LicenciaInfo
    $TempEsc    = Convert-ToHtmlEncoded $Datos.TempInfo
    $BatEsc     = Convert-ToHtmlEncoded $Datos.BateriaInfo
    $DefEsc     = Convert-ToHtmlEncoded $Datos.DefenderInfo
    $DumpEsc    = Convert-ToHtmlEncoded $Datos.MinidumpInfo
    $TotalProg  = Convert-ToHtmlEncoded "$($Datos.TotalProgramas)"

    $DiscosArr    = @($Datos.Discos)
    $VolsArr      = @($Datos.Volumenes)
    $RedArr       = @($Datos.Red)
    $TopCpuArr    = @($Datos.TopCpu)
    $TopRamArr    = @($Datos.TopRam)
    $ServiciosArr = @($Datos.ServiciosDetenidos)
    $StartupArr   = @($Datos.Inicio)
    $ProcsArr     = @($Datos.Procesos)
    $ProgArr      = @($Datos.Programas)
    $DriversArr   = @($Datos.DriversFalla)
    $EventosArr   = @($Datos.Eventos)

    # Badges de resumen superior
    $DiscosOk = ($DiscosArr | Where-Object { $_.Salud -notmatch 'Healthy' }).Count -eq 0 -and $DiscosArr.Count -gt 0
    $BadgeDiscos = if ($DiscosOk) { '<span class="badge badge-ok">SALUDABLE</span>' } else { '<span class="badge badge-warn">REVISAR</span>' }

    $BadgeRed = if ($RedArr.Count -gt 0) { '<span class="badge badge-ok">CONECTADO</span>' } else { '<span class="badge badge-warn">SIN RED</span>' }

    $BadgeDrivers = if ($DriversArr.Count -eq 0) { '<span class="badge badge-ok">0 FALLAS</span>' } else { "<span class=`"badge badge-err`">$($DriversArr.Count) FALLA(S)</span>" }

    $BadgeProcs = if ($ProcsArr.Count -eq 0) { '<span class="badge badge-ok">LIMPIO</span>' } else { "<span class=`"badge badge-warn`">$($ProcsArr.Count) AVISO(S)</span>" }

    $BadgeEventos = if ($EventosArr.Count -eq 0) { '<span class="badge badge-ok">ESTABLE</span>' } else { "<span class=`"badge badge-err`">$($EventosArr.Count) CRÍTICO(S)</span>" }

    $FilasDiscos = if ($DiscosArr.Count -gt 0) {
        ($DiscosArr | ForEach-Object {
            $cls = if ($_.Salud -match 'Healthy') { 'badge-ok' } else { 'badge-err' }
            "<tr><td><strong>$(Convert-ToHtmlEncoded $_.Disco)</strong></td><td>$(Convert-ToHtmlEncoded $_.Tipo)</td><td><span class=`"badge $cls`">$(Convert-ToHtmlEncoded $_.Salud)</span></td><td>$(Convert-ToHtmlEncoded $_.Tamano)</td></tr>"
        }) -join "`n"
    } else { "<tr><td colspan='4'>Sin datos de discos físicos</td></tr>" }

    $FilasVols = if ($VolsArr.Count -gt 0) {
        ($VolsArr | ForEach-Object {
            "<tr><td><strong>$(Convert-ToHtmlEncoded $_.Unidad)</strong></td><td>$(Convert-ToHtmlEncoded $_.Etiqueta)</td><td>$(Convert-ToHtmlEncoded $_.Libre)</td><td>$(Convert-ToHtmlEncoded $_.Total)</td></tr>"
        }) -join "`n"
    } else { "<tr><td colspan='4'>Sin volúmenes lógicos</td></tr>" }

    $FilasRed = if ($RedArr.Count -gt 0) {
        ($RedArr | ForEach-Object {
            "<tr><td><strong>$(Convert-ToHtmlEncoded $_.Adaptador)</strong></td><td class=`"nowrap`"><code>$(Convert-ToHtmlEncoded $_.IP)</code></td><td>$(Convert-ToHtmlEncoded $_.Gateway)</td><td>$(Convert-ToHtmlEncoded $_.DNS)</td><td>$(Convert-ToHtmlEncoded $_.Conectividad)</td></tr>"
        }) -join "`n"
    } else { "<tr><td colspan='5'>Sin adaptadores activos o sin datos de red</td></tr>" }

    $FilasTopCpu = if ($TopCpuArr.Count -gt 0) {
        ($TopCpuArr | ForEach-Object {
            "<tr><td><strong>$(Convert-ToHtmlEncoded $_.Nombre)</strong></td><td>$(Convert-ToHtmlEncoded $_.PID)</td><td>$(Convert-ToHtmlEncoded $_.CpuSeg) s</td><td>$(Convert-ToHtmlEncoded $_.RamMB) MB</td><td><code>$(Convert-ToHtmlEncoded $_.Ruta)</code></td></tr>"
        }) -join "`n"
    } else { "<tr><td colspan='5'>Sin datos de consumo CPU</td></tr>" }

    $FilasTopRam = if ($TopRamArr.Count -gt 0) {
        ($TopRamArr | ForEach-Object {
            "<tr><td><strong>$(Convert-ToHtmlEncoded $_.Nombre)</strong></td><td>$(Convert-ToHtmlEncoded $_.PID)</td><td>$(Convert-ToHtmlEncoded $_.RamMB) MB</td><td>$(Convert-ToHtmlEncoded $_.CpuSeg) s</td><td><code>$(Convert-ToHtmlEncoded $_.Ruta)</code></td></tr>"
        }) -join "`n"
    } else { "<tr><td colspan='5'>Sin datos de consumo RAM</td></tr>" }

    $FilasServicios = if ($ServiciosArr.Count -gt 0) {
        ($ServiciosArr | ForEach-Object {
            "<tr><td><strong>$(Convert-ToHtmlEncoded $_.Nombre)</strong></td><td>$(Convert-ToHtmlEncoded $_.Servicio)</td><td><span class=`"badge badge-warn`">$(Convert-ToHtmlEncoded $_.Estado)</span></td></tr>"
        }) -join "`n"
    } else { "<tr><td colspan='3'>Todos los servicios automáticos esenciales están en ejecución</td></tr>" }

    $FilasStartup = if ($StartupArr.Count -gt 0) {
        ($StartupArr | ForEach-Object {
            "<tr><td><strong>$(Convert-ToHtmlEncoded $_.Nombre)</strong></td><td>$(Convert-ToHtmlEncoded $_.Ubicacion)</td><td><code>$(Convert-ToHtmlEncoded $_.Comando)</code></td></tr>"
        }) -join "`n"
    } else { "<tr><td colspan='3'>Sin elementos de inicio detectados</td></tr>" }

    $FilasProcs = if ($ProcsArr.Count -gt 0) {
        ($ProcsArr | ForEach-Object {
            "<tr><td><strong>$(Convert-ToHtmlEncoded $_.Nombre)</strong></td><td>$(Convert-ToHtmlEncoded $_.PID)</td><td><code>$(Convert-ToHtmlEncoded $_.Ruta)</code></td></tr>"
        }) -join "`n"
    } else { "<tr><td colspan='3'>Sin procesos en Temp o rutas AppData fuera de lo común</td></tr>" }

    $FilasDrivers = if ($DriversArr.Count -gt 0) {
        ($DriversArr | ForEach-Object {
            $HwId = $_.HwId
            $Link = if ($HwId) {
                $Url = "https://www.driveridentifier.com/scan/driver_file_detail.php?inf_file_id=&hardware_id=$([uri]::EscapeDataString($HwId))"
                "<a class=`"btn-link`" href=`"$Url`" target=`"_blank`" rel=`"noopener noreferrer`">Buscar HWID</a>"
            } else { "<span class=`"badge badge-warn`">Sin HWID</span>" }
            "<tr><td><strong>$(Convert-ToHtmlEncoded $_.Dispositivo)</strong></td><td><span class=`"badge badge-err`">$(Convert-ToHtmlEncoded $_.Problema)</span></td><td><code>$(Convert-ToHtmlEncoded $HwId)</code></td><td>$Link</td></tr>"
        }) -join "`n"
    } else { "<tr><td colspan='4'>Sin dispositivos presentes con falla real de driver</td></tr>" }

    $FilasEventos = if ($EventosArr.Count -gt 0) {
        ($EventosArr | ForEach-Object {
            "<tr><td>$(Convert-ToHtmlEncoded $_.Fecha)</td><td><span class=`"badge badge-err`">$(Convert-ToHtmlEncoded $_.Id)</span></td><td>$(Convert-ToHtmlEncoded $_.Origen)</td></tr>"
        }) -join "`n"
    } else { "<tr><td colspan='3'>Sin eventos críticos registrados en los últimos 7 días</td></tr>" }

    $FilasProgramas = if ($ProgArr.Count -gt 0) {
        ($ProgArr | ForEach-Object {
            "<tr><td><strong>$(Convert-ToHtmlEncoded $_.Nombre)</strong></td><td>$(Convert-ToHtmlEncoded $_.Version)</td><td>$(Convert-ToHtmlEncoded $_.Fabricante)</td><td>$(Convert-ToHtmlEncoded $_.Instalado)</td></tr>"
        }) -join "`n"
    } else { "<tr><td colspan='4'>Sin programas listados</td></tr>" }

    $HtmlDoc = @"
<!DOCTYPE html>
<html lang="es">
<head>
<meta charset="UTF-8">
<title>Diagnóstico Taller - $NombreMaquina</title>
<style>
  :root {
    --bg: #0b0f17;
    --card: #131926;
    --card2: #192234;
    --border: #263248;
    --text: #e6edf3;
    --muted: #93a1b5;
    --accent: #38bdf8;
    --ok-bg: rgba(34,197,94,.16);
    --ok-tx: #4ade80;
    --warn-bg: rgba(245,158,11,.16);
    --warn-tx: #fbbf24;
    --err-bg: rgba(239,68,68,.16);
    --err-tx: #f87171;
  }
  * { box-sizing: border-box; }
  body { font-family: 'Segoe UI', system-ui, -apple-system, sans-serif; margin: 0; padding: 26px; background: var(--bg); color: var(--text); }
  .wrap { max-width: 1280px; margin: 0 auto; }
  .topbar { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 12px; background: linear-gradient(135deg, #131926 0%, #172033 100%); border: 1px solid var(--border); border-radius: 14px; padding: 20px 24px; margin-bottom: 18px; }
  .brand { font-size: 11px; letter-spacing: 1.5px; text-transform: uppercase; color: var(--accent); font-weight: 700; margin-bottom: 4px; }
  h1 { margin: 0; font-size: 22px; color: #f8fafc; }
  .meta { color: var(--muted); font-size: 13px; margin-top: 4px; }
  .btn-print { background: var(--card2); color: var(--text); border: 1px solid var(--border); padding: 9px 14px; border-radius: 8px; font-size: 13px; font-weight: 600; cursor: pointer; }
  .btn-print:hover { border-color: var(--accent); color: var(--accent); }

  .kpi-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 12px; margin-bottom: 22px; }
  .kpi { background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 14px 16px; }
  .kpi-title { font-size: 12px; color: var(--muted); margin-bottom: 8px; display: flex; justify-content: space-between; align-items: center; }
  .kpi-val { font-size: 14px; font-weight: 600; color: #f8fafc; }

  .section { margin-bottom: 22px; }
  h2 { margin: 0 0 10px 0; font-size: 15px; text-transform: uppercase; letter-spacing: .6px; color: var(--accent); display: flex; align-items: center; gap: 8px; }
  .info-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(340px, 1fr)); gap: 10px; background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 16px; font-size: 13px; }
  .info-item { background: #0f1420; border: 1px solid #1e293b; border-radius: 8px; padding: 10px 12px; }
  .info-item span { display: block; font-size: 11px; color: var(--muted); text-transform: uppercase; margin-bottom: 3px; }

  table { width: 100%; border-collapse: collapse; background: var(--card); border: 1px solid var(--border); border-radius: 12px; overflow: hidden; font-size: 13px; margin-bottom: 10px; }
  th, td { border-bottom: 1px solid var(--border); padding: 9px 12px; text-align: left; vertical-align: top; }
  th { background: var(--card2); color: #f8fafc; font-weight: 600; font-size: 12px; }
  tr:last-child td { border-bottom: none; }
  code { background: #090d14; border: 1px solid #1e293b; padding: 2px 6px; border-radius: 5px; color: #7dd3fc; font-size: 12px; word-break: break-all; }
  .nowrap { white-space: nowrap; }
  .nowrap code { word-break: normal; }

  .badge { display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 700; }
  .badge-ok { background: var(--ok-bg); color: var(--ok-tx); border: 1px solid rgba(34,197,94,.35); }
  .badge-warn { background: var(--warn-bg); color: var(--warn-tx); border: 1px solid rgba(245,158,11,.35); }
  .badge-err { background: var(--err-bg); color: var(--err-tx); border: 1px solid rgba(239,68,68,.35); }
  .btn-link { display: inline-block; padding: 4px 10px; border-radius: 6px; background: rgba(56,189,248,.14); color: var(--accent); border: 1px solid rgba(56,189,248,.35); text-decoration: none; font-weight: 600; font-size: 12px; }
  .btn-link:hover { background: rgba(56,189,248,.24); }

  @media print {
    body { background: #fff; color: #111; padding: 0; }
    .btn-print { display: none; }
    .topbar, .kpi, .info-grid, table { background: #fff; border-color: #ccc; }
    .info-item { background: #f8fafc; border-color: #ddd; }
    th { background: #eef2f6; color: #111; }
    code { background: #f1f5f9; color: #0f172a; border-color: #cbd5e1; }
  }
</style>
</head>
<body>
<div class="wrap">
  <div class="topbar">
    <div>
      <div class="brand">MS Soluciones Informáticas · Reporte Técnico</div>
      <h1>$NombreMaquina</h1>
      <div class="meta">$ResumenEsc · Generado: $FechaGen</div>
    </div>
    <button class="btn-print" onclick="window.print()">Imprimir / Guardar PDF</button>
  </div>

  <div class="kpi-grid">
    <div class="kpi"><div class="kpi-title">Almacenamiento $BadgeDiscos</div><div class="kpi-val">$($DiscosArr.Count) unidad(es) física(s)</div></div>
    <div class="kpi"><div class="kpi-title">Conectividad $BadgeRed</div><div class="kpi-val">$($RedArr.Count) interfaz(ces) activa(s)</div></div>
    <div class="kpi"><div class="kpi-title">Drivers PnP $BadgeDrivers</div><div class="kpi-val">$($DriversArr.Count) dispositivo(s) con error</div></div>
    <div class="kpi"><div class="kpi-title">Temp / AppData $BadgeProcs</div><div class="kpi-val">$($ProcsArr.Count) proceso(s) detectado(s)</div></div>
    <div class="kpi"><div class="kpi-title">Eventos Críticos $BadgeEventos</div><div class="kpi-val">$($EventosArr.Count) evento(s) (7 días)</div></div>
  </div>

  <div class="section">
    <h2>1. Hardware, BIOS, Sistema y Estado General</h2>
    <div class="info-grid">
      <div class="info-item"><span>Equipo y Sistema</span>$ResumenEsc</div>
      <div class="info-item"><span>BIOS / Número de Serie</span>$BiosEsc</div>
      <div class="info-item"><span>Procesador</span>$CpuEsc</div>
      <div class="info-item"><span>Memoria RAM</span>$RamEsc</div>
      <div class="info-item"><span>Batería</span>$BatEsc</div>
      <div class="info-item"><span>Temperatura ACPI</span>$TempEsc</div>
      <div class="info-item"><span>Windows Defender</span>$DefEsc</div>
      <div class="info-item"><span>Licencia Windows</span>$LicEsc</div>
    </div>
  </div>

  <div class="section">
    <h2>2. Discos Físicos y Volúmenes</h2>
    <table>
      <thead><tr><th>Disco</th><th>Tipo</th><th>Salud</th><th>Tamaño</th></tr></thead>
      <tbody>$FilasDiscos</tbody>
    </table>
    <table>
      <thead><tr><th>Unidad</th><th>Etiqueta</th><th>Espacio Libre</th><th>Espacio Total</th></tr></thead>
      <tbody>$FilasVols</tbody>
    </table>
  </div>

  <div class="section">
    <h2>3. Red y Conectividad</h2>
    <table>
      <thead><tr><th>Adaptador</th><th>IPv4</th><th>Gateway</th><th>DNS</th><th>Pruebas ICMP</th></tr></thead>
      <tbody>$FilasRed</tbody>
    </table>
  </div>

  <div class="section">
    <h2>4. Consumo de Recursos (Top Procesos)</h2>
    <table>
      <thead><tr><th>Top CPU (Proceso)</th><th>PID</th><th>Tiempo CPU</th><th>RAM</th><th>Ruta</th></tr></thead>
      <tbody>$FilasTopCpu</tbody>
    </table>
    <table>
      <thead><tr><th>Top RAM (Proceso)</th><th>PID</th><th>RAM</th><th>Tiempo CPU</th><th>Ruta</th></tr></thead>
      <tbody>$FilasTopRam</tbody>
    </table>
  </div>

  <div class="section">
    <h2>5. Servicios Automáticos Detenidos</h2>
    <table>
      <thead><tr><th>Nombre Descriptivo</th><th>Servicio</th><th>Estado</th></tr></thead>
      <tbody>$FilasServicios</tbody>
    </table>
  </div>

  <div class="section">
    <h2>6. Inicio Automático (Startup)</h2>
    <table>
      <thead><tr><th>Aplicación / Tarea</th><th>Ubicación</th><th>Comando</th></tr></thead>
      <tbody>$FilasStartup</tbody>
    </table>
  </div>

  <div class="section">
    <h2>7. Procesos en Temp o AppData (Sin Rutas Comunes)</h2>
    <table>
      <thead><tr><th>Proceso</th><th>PID</th><th>Ruta Ejecutable</th></tr></thead>
      <tbody>$FilasProcs</tbody>
    </table>
  </div>

  <div class="section">
    <h2>8. Dispositivos Presentes con Falla de Driver</h2>
    <table>
      <thead><tr><th>Dispositivo</th><th>Código / Problema</th><th>Hardware ID</th><th>Driver Identifier</th></tr></thead>
      <tbody>$FilasDrivers</tbody>
    </table>
  </div>

  <div class="section">
    <h2>9. Eventos Críticos (7 días) y Minidumps</h2>
    <div class="info-grid" style="margin-bottom:10px;"><div class="info-item"><span>Minidumps</span>$DumpEsc</div></div>
    <table>
      <thead><tr><th>Fecha / Hora</th><th>Event ID</th><th>Origen</th></tr></thead>
      <tbody>$FilasEventos</tbody>
    </table>
  </div>

  <div class="section">
    <h2>10. Programas Instalados ($TotalProg)</h2>
    <table>
      <thead><tr><th>Programa</th><th>Versión</th><th>Fabricante</th><th>Fecha</th></tr></thead>
      <tbody>$FilasProgramas</tbody>
    </table>
  </div>
</div>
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
    Write-Host "==========================================================" -ForegroundColor Cyan
    Write-Host "   DIAGNÓSTICO INTEGRAL DE SISTEMA, RED Y HARDWARE        " -ForegroundColor White
    Write-Host "==========================================================" -ForegroundColor Cyan

    $EquipoResumen = "Equipo Windows 11"
    $EtiquetaMaquina = "Equipo"
    $DatosReporte = @{
        ResumenEquipo      = "No disponible"
        BiosInfo           = "No disponible"
        CpuInfo            = "No disponible"
        RamInfo            = "No disponible"
        LicenciaInfo       = "No disponible"
        TempInfo           = "Sensores térmicos ACPI no expuestos"
        DefenderInfo       = "No disponible"
        BateriaInfo        = "No se detectó batería instalada"
        MinidumpInfo       = "Sin minidumps recientes"
        TotalProgramas     = 0
        Discos             = @()
        Volumenes          = @()
        Red                = @()
        TopCpu             = @()
        TopRam             = @()
        ServiciosDetenidos = @()
        Inicio             = @()
        Procesos           = @()
        Programas          = @()
        DriversFalla       = @()
        Eventos            = @()
    }

    # 1. Info Básica del Equipo, BIOS, SO, RAM, CPU, Licencia y Temperatura
    try {
        $OS   = Get-CimInstance Win32_OperatingSystem
        $CS   = Get-CimInstance Win32_ComputerSystem
        $BIOS = Get-CimInstance Win32_BIOS | Select-Object -First 1
        $Cpu  = Get-CimInstance Win32_Processor | Select-Object -First 1
        $Mods = @(Get-CimInstance Win32_PhysicalMemory -ErrorAction SilentlyContinue)

        $RamUsableGB = [math]::Round($CS.TotalPhysicalMemory / 1GB, 2)
        $RamModulosGB = if ($Mods.Count -gt 0) {
            [math]::Round((($Mods | Measure-Object -Property Capacity -Sum).Sum) / 1GB, 2)
        } else { $RamUsableGB }
        $VelRam = ($Mods | Where-Object { $_.Speed } | Select-Object -First 1).Speed
        $TextoVel = if ($VelRam) { " @ ${VelRam} MHz" } else { "" }
        $DatosReporte.RamInfo = "Instalada: $RamModulosGB GB ($($Mods.Count) módulo(s)$TextoVel) | Usable SO: $RamUsableGB GB"

        if ($BIOS) {
            $DatosReporte.BiosInfo = "Versión: $($BIOS.SMBIOSBIOSVersion) | Fecha: $($BIOS.ReleaseDate) | Serial: $($BIOS.SerialNumber)"
        }

        $EquipoResumen = "$($CS.Manufacturer) $($CS.Model) | RAM usable: $RamUsableGB GB | $($OS.Caption) (Build $($OS.BuildNumber))"
        $EtiquetaMaquina = "$($CS.Manufacturer)_$($CS.Model)"
        $DatosReporte.ResumenEquipo = $EquipoResumen

        Write-Log "Equipo: $($CS.Manufacturer) $($CS.Model) | $($DatosReporte.RamInfo)"
        if ($BIOS) { Write-Log "BIOS: $($DatosReporte.BiosInfo)" }
        Write-Log "SO: $($OS.Caption) (Compilación $($OS.BuildNumber)) | Último arranque: $($OS.LastBootUpTime)"
        if ($Cpu) {
            $DatosReporte.CpuInfo = "$($Cpu.Name) | Carga actual: $($Cpu.LoadPercentage)%"
            Write-Log "CPU: $($Cpu.Name) | Carga actual: $($Cpu.LoadPercentage)%"
        }
    } catch { Write-Log "Error leyendo info del sistema/BIOS/RAM/CPU: $_" "ERROR" }

    try {
        $Lic = Get-CimInstance SoftwareLicensingProduct -Filter "ApplicationID='55c92734-d682-4d71-983e-d6ec3f16059f' AND PartialProductKey IS NOT NULL" -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($Lic) {
            $EstadoLic = switch ($Lic.LicenseStatus) {
                0 { "Sin licencia" }
                1 { "Con licencia (Activado)" }
                2 { "Período de gracia inicial" }
                3 { "Período de gracia adicional" }
                4 { "Gracia no original" }
                5 { "Notificación" }
                6 { "Gracia extendida" }
                default { "Código $($Lic.LicenseStatus)" }
            }
            $DatosReporte.LicenciaInfo = "$($Lic.Name) | Estado: $EstadoLic"
            $NivelLic = if ($Lic.LicenseStatus -eq 1) { "OK" } else { "WARN" }
            Write-Log "Licencia Windows: $EstadoLic" $NivelLic
        }
    } catch { Write-Log "No se pudo consultar estado de licencia: $_" "WARN" }

    try {
        $Zonas = Get-CimInstance -Namespace "root\wmi" -ClassName "MSAcpi_ThermalZoneTemperature" -ErrorAction SilentlyContinue
        if ($Zonas) {
            $LecturasTemp = @()
            foreach ($z in $Zonas) {
                $TempC = [math]::Round((($z.CurrentTemperature / 10) - 273.15), 1)
                if ($TempC -gt 0 -and $TempC -lt 130) {
                    $NivelTemp = if ($TempC -ge 85) { "WARN" } else { "OK" }
                    Write-Log "Sensor térmico ($($z.InstanceName)): $TempC °C" $NivelTemp
                    $LecturasTemp += "$TempC °C"
                }
            }
            if ($LecturasTemp.Count -gt 0) {
                $DatosReporte.TempInfo = ($LecturasTemp -join " | ")
            }
        } else {
            Write-Log "Sensores térmicos ACPI no expuestos por firmware/driver." "WARN"
        }
    } catch { Write-Log "No se pudo consultar temperatura térmica: $_" "WARN" }

    # 2. Salud de Discos Físicos y Espacio Libre
    Write-Host "`n--- Estado de Unidades de Almacenamiento y Espacio ---" -ForegroundColor Yellow
    try {
        $DiscosFisicos = @(Get-PhysicalDisk -ErrorAction SilentlyContinue)
        if ($DiscosFisicos.Count -gt 0) {
            $DiscosFisicos | Select-Object FriendlyName, MediaType, HealthStatus, OperationalStatus, @{N='SizeGB';E={[math]::Round($_.Size/1GB,0)}} | Format-Table -AutoSize
            $DatosReporte.Discos = @($DiscosFisicos | ForEach-Object {
                [PSCustomObject]@{
                    Disco  = $_.FriendlyName
                    Tipo   = $_.MediaType
                    Salud  = "$($_.HealthStatus) ($($_.OperationalStatus))"
                    Tamano = "$([math]::Round($_.Size/1GB,0)) GB"
                }
            })
        }
        $Vols = @(Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3" -ErrorAction SilentlyContinue)
        if ($Vols.Count -gt 0) {
            $Vols | Select-Object DeviceID, VolumeName, @{N='LibreGB';E={[math]::Round($_.FreeSpace/1GB,1)}}, @{N='TotalGB';E={[math]::Round($_.Size/1GB,1)}} | Format-Table -AutoSize
            $DatosReporte.Volumenes = @($Vols | ForEach-Object {
                [PSCustomObject]@{
                    Unidad   = $_.DeviceID
                    Etiqueta = if ($_.VolumeName) { $_.VolumeName } else { "Sin etiqueta" }
                    Libre    = "$([math]::Round($_.FreeSpace/1GB,1)) GB"
                    Total    = "$([math]::Round($_.Size/1GB,1)) GB"
                }
            })
        }
    } catch { Write-Log "No se pudo consultar discos/volúmenes: $_" "WARN" }

    # 3. Estado de Red, IP/DNS y Conectividad
    Write-Host "--- Estado de Red y Conectividad ---" -ForegroundColor Yellow
    try {
        $AdaptersUp = @(Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq 'Up' })
        if ($AdaptersUp.Count -gt 0) {
            $PingsResumen = @()
            foreach ($destino in @("1.1.1.1", "8.8.8.8")) {
                $Ping = Test-Connection -ComputerName $destino -Count 2 -ErrorAction SilentlyContinue
                if ($Ping) {
                    $AvgMs = [math]::Round((($Ping | Measure-Object -Property ResponseTime -Average).Average), 1)
                    Write-Log "Conectividad hacia $destino : OK (latencia promedio ${AvgMs} ms)" "OK"
                    $PingsResumen += "${destino}: ${AvgMs} ms"
                } else {
                    Write-Log "Sin respuesta ICMP hacia $destino (posible sin internet o ICMP bloqueado)." "WARN"
                    $PingsResumen += "${destino}: Sin respuesta"
                }
            }
            $TextoPing = ($PingsResumen -join " / ")

            $ListaRed = @()
            foreach ($ad in $AdaptersUp) {
                $IpInfo  = (Get-NetIPAddress -InterfaceIndex $ad.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | Select-Object -First 1).IPAddress
                $GwInfo  = (Get-NetRoute -InterfaceIndex $ad.ifIndex -DestinationPrefix "0.0.0.0/0" -ErrorAction SilentlyContinue | Select-Object -First 1).NextHop
                $DnsInfo = ((Get-DnsClientServerAddress -InterfaceIndex $ad.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses) -join ", "
                Write-Log "Adaptador activo: $($ad.Name) ($($ad.InterfaceDescription)) | IP: $IpInfo | GW: $GwInfo | DNS: $DnsInfo" "OK"
                $ListaRed += [PSCustomObject]@{
                    Adaptador    = "$($ad.Name) ($($ad.InterfaceDescription))"
                    IP           = if ($IpInfo) { $IpInfo } else { "N/D" }
                    Gateway      = if ($GwInfo) { $GwInfo } else { "N/D" }
                    DNS          = if ($DnsInfo) { $DnsInfo } else { "N/D" }
                    Conectividad = $TextoPing
                }
            }
            $DatosReporte.Red = @($ListaRed)
        } else {
            Write-Log "No hay adaptadores de red activos (Status = Up)." "WARN"
        }
    } catch { Write-Log "Error diagnosticando red: $_" "WARN" }

    # 4. Estado de Batería, Desgaste Real y Reporte HTML
    Write-Host "`n--- Estado de Batería ---" -ForegroundColor Yellow
    try {
        $Baterias = @(Get-CimInstance Win32_Battery -ErrorAction SilentlyContinue)
        if ($Baterias.Count -gt 0) {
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

            $LineasBat = @()
            foreach ($bat in $Baterias) {
                $EstadoLegible = switch ($bat.BatteryStatus) {
                    1 { "Descargando" }
                    2 { "Conectada a CA / Cargando" }
                    3 { "Completamente cargada" }
                    4 { "Baja" }
                    5 { "Crítica" }
                    default { "Código $($bat.BatteryStatus)" }
                }
                $MsgBat = "Batería: $($bat.Name) | Carga: $($bat.EstimatedChargeRemaining)% | Estado: $EstadoLegible$SaludTexto"
                Write-Log $MsgBat "OK"
                $LineasBat += $MsgBat
            }
            $DatosReporte.BateriaInfo = ($LineasBat -join " ; ")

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
            $MsgDef = "RTP: $($MpStatus.RealTimeProtectionEnabled) | Definiciones: $($MpStatus.AntivirusSignatureVersion) (Última act.: $($MpStatus.AntivirusSignatureLastUpdated))"
            Write-Log "Defender $MsgDef" $NivelDef
            $DatosReporte.DefenderInfo = $MsgDef
        }
        $Amenazas = @(Get-MpThreatDetection -ErrorAction SilentlyContinue | Where-Object { $_.ThreatStatusID -in 1, 2 })
        if ($Amenazas.Count -gt 0) {
            foreach ($am in $Amenazas) {
                Write-Log "Amenaza registrada: $($am.ThreatName) | Ruta: $($am.Resources)" "WARN"
            }
        } else {
            Write-Log "Sin detecciones activas recientes en Defender." "OK"
        }
    } catch { Write-Log "No se pudo consultar estado de Defender: $_" "WARN" }

    # 6. Top Procesos por Consumo de CPU y RAM
    Write-Host "`n--- Top Procesos por Consumo (CPU y RAM) ---" -ForegroundColor Yellow
    try {
        $TodosProcs = @(Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.Id -gt 4 })
        $TopCpuProcs = @($TodosProcs | Sort-Object CPU -Descending | Select-Object -First 8)
        $TopRamProcs = @($TodosProcs | Sort-Object WorkingSet64 -Descending | Select-Object -First 8)

        $DatosReporte.TopCpu = @($TopCpuProcs | ForEach-Object {
            $rutaP = try { $_.Path } catch { "N/D" }
            [PSCustomObject]@{
                Nombre = $_.ProcessName
                PID    = $_.Id
                CpuSeg = [math]::Round($_.CPU, 1)
                RamMB  = [math]::Round($_.WorkingSet64 / 1MB, 1)
                Ruta   = if ($rutaP) { $rutaP } else { "Sistema / Protegido" }
            }
        })

        $DatosReporte.TopRam = @($TopRamProcs | ForEach-Object {
            $rutaP = try { $_.Path } catch { "N/D" }
            [PSCustomObject]@{
                Nombre = $_.ProcessName
                PID    = $_.Id
                RamMB  = [math]::Round($_.WorkingSet64 / 1MB, 1)
                CpuSeg = [math]::Round($_.CPU, 1)
                Ruta   = if ($rutaP) { $rutaP } else { "Sistema / Protegido" }
            }
        })

        $DatosReporte.TopRam | Select-Object Nombre, PID, RamMB, CpuSeg | Format-Table -AutoSize
        Write-Log "Top de consumo CPU/RAM capturado para reporte HTML." "OK"
    } catch { Write-Log "Error consultando consumo de procesos: $_" "WARN" }

    # 7. Servicios Automáticos Detenidos
    Write-Host "--- Servicios Automáticos Detenidos ---" -ForegroundColor Yellow
    try {
        $IgnorarServicios = @('MapsBroker', 'DoSvc', 'edgeupdate', 'gupdate', 'sppsvc', 'WbioSrvc', 'CDPSvc', 'tiledatamodelsvc')
        $ServDetenidos = @(Get-CimInstance Win32_Service -ErrorAction SilentlyContinue | Where-Object {
            $_.StartMode -eq 'Auto' -and $_.State -ne 'Running' -and ($IgnorarServicios -notcontains $_.Name)
        })
        if ($ServDetenidos.Count -gt 0) {
            $ServDetenidos | Select-Object DisplayName, Name, State | Format-Table -AutoSize
            $DatosReporte.ServiciosDetenidos = @($ServDetenidos | ForEach-Object {
                [PSCustomObject]@{
                    Nombre   = $_.DisplayName
                    Servicio = $_.Name
                    Estado   = $_.State
                }
            })
            Write-Log "Se encontraron $($ServDetenidos.Count) servicio(s) automático(s) detenido(s)." "WARN"
        } else {
            Write-Log "Sin servicios automáticos esenciales detenidos." "OK"
        }
    } catch { Write-Log "Error consultando servicios: $_" "WARN" }

    # 8. Inicio Automático (Startup)
    Write-Host "`n--- Elementos de Inicio Automático (Startup) ---" -ForegroundColor Yellow
    try {
        $StartupItems = @(Get-CimInstance Win32_StartupCommand -ErrorAction SilentlyContinue)
        if ($StartupItems.Count -gt 0) {
            $StartupItems | Select-Object Name, Location, Command | Format-Table -AutoSize
            $DatosReporte.Inicio = @($StartupItems | ForEach-Object {
                [PSCustomObject]@{
                    Nombre    = $_.Name
                    Ubicacion = $_.Location
                    Comando   = $_.Command
                }
            })
            Write-Log "Elementos de inicio detectados: $($StartupItems.Count)." "OK"
        } else {
            Write-Log "No se detectaron elementos de inicio automático." "OK"
        }
    } catch { Write-Log "Error consultando inicio automático: $_" "WARN" }

    # 9. Procesos Activos desde Temp o AppData (Filtrando rutas comunes de AppData)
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

        $ProcsSospechosos = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object {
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
        } | Select-Object Name, ProcessId, ExecutablePath)

        if ($ProcsSospechosos.Count -gt 0) {
            $ProcsSospechosos | Format-Table Name, ProcessId, ExecutablePath -AutoSize
            Write-Log "Se detectaron $($ProcsSospechosos.Count) proceso(s) en Temp o rutas AppData poco comunes." "WARN"
            $DatosReporte.Procesos = @($ProcsSospechosos | ForEach-Object {
                [PSCustomObject]@{
                    Nombre = $_.Name
                    PID    = $_.ProcessId
                    Ruta   = $_.ExecutablePath
                }
            })
        } else {
            Write-Log "No hay procesos activos en Temp o rutas AppData fuera de lo común." "OK"
        }
    } catch { Write-Log "Error revisando rutas de procesos: $_" "WARN" }

    # 10. Drivers con Falla Real (Presentes y sin CM_PROB_PHANTOM) + Reporte HTML
    Write-Host "`n--- Dispositivos Presentes con Falla de Driver ---" -ForegroundColor Yellow
    try {
        $FallasDriver = @(Get-PnpDevice | Where-Object {
            $_.Present -eq $true -and
            $_.ConfigManagerErrorCode -ne 0 -and
            $_.Problem -ne 'CM_PROB_PHANTOM'
        })
        if ($FallasDriver.Count -gt 0) {
            $ListaDrivers = @()
            foreach ($dev in $FallasDriver) {
                $HwId = ($dev.HardwareID | Select-Object -First 1)
                Write-Log "FALLA: $($dev.FriendlyName) | Código: $($dev.ConfigManagerErrorCode) ($($dev.Problem)) | HWID: $HwId" "ERROR"
                if ($HwId) {
                    Write-Host "   -> Buscar en DriverIdentifier: https://www.driveridentifier.com/scan/driver_file_detail.php?inf_file_id=&hardware_id=$([uri]::EscapeDataString($HwId))" -ForegroundColor DarkGray
                }
                $ListaDrivers += [PSCustomObject]@{
                    Dispositivo = $dev.FriendlyName
                    Problema    = "$($dev.ConfigManagerErrorCode) ($($dev.Problem))"
                    HwId        = $HwId
                }
            }
            $DatosReporte.DriversFalla = @($ListaDrivers)
            $RutaHtmlDrivers = Export-ReporteDriversFallaHtml -DispositivosConFalla $FallasDriver -EquipoInfo $EquipoResumen
            Write-Log "Reporte HTML de drivers con falla generado en: $RutaHtmlDrivers" "OK"
        } else {
            Write-Log "No hay dispositivos presentes con falla real de driver." "OK"
        }
    } catch { Write-Log "Error consultando dispositivos PnP: $_" "ERROR" }

    # 11. Últimos Errores Críticos / BSOD y Minidumps (Últimos 7 días)
    Write-Host "`n--- Eventos Críticos (Kernel-Power / BugCheck - Últimos 7 días) ---" -ForegroundColor Yellow
    try {
        $Eventos = @(Get-WinEvent -FilterHashtable @{
            LogName   = 'System'
            Level     = 1 # Crítico
            StartTime = (Get-Date).AddDays(-7)
        } -ErrorAction SilentlyContinue | Select-Object -First 5 TimeCreated, Id, ProviderName)

        if ($Eventos.Count -gt 0) {
            $Eventos | Format-Table TimeCreated, Id, ProviderName -AutoSize
            Write-Log "Se encontraron eventos críticos recientes. Revisar visor o minidumps." "WARN"
            $DatosReporte.Eventos = @($Eventos | ForEach-Object {
                [PSCustomObject]@{
                    Fecha  = $_.TimeCreated
                    Id     = $_.Id
                    Origen = $_.ProviderName
                }
            })
        } else {
            Write-Log "Sin apagados inesperados ni BSOD registrados en los últimos 7 días." "OK"
        }

        $MinidumpDir = "$env:windir\Minidump"
        if (Test-Path $MinidumpDir) {
            $Dumps = @(Get-ChildItem -Path $MinidumpDir -Filter "*.dmp" -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending)
            if ($Dumps.Count -gt 0) {
                $MsgDump = "Encontrados ($($Dumps.Count)). Último: $($Dumps[0].Name) ($($Dumps[0].LastWriteTime))"
                Write-Log "Minidumps $MsgDump" "WARN"
                $DatosReporte.MinidumpInfo = $MsgDump
            }
        }
    } catch { Write-Log "Sin eventos críticos que mostrar." "OK" }

    # 12. Programas Instalados (Registro Uninstall - rápido y sin disparar MSI)
    Write-Host "`n--- Programas Instalados (Top 40 en consola / Todos en HTML) ---" -ForegroundColor Yellow
    try {
        $InfoProg = Get-ProgramasInstaladosTaller -LimiteConsola 40
        $DatosReporte.Programas = @($InfoProg.Todos)
        $DatosReporte.TotalProgramas = $InfoProg.Total
        if ($InfoProg.Total -gt 0) {
            $InfoProg.Consola | Format-Table Nombre, Version, Fabricante, Instalado -AutoSize
            Write-Log "Programas instalados detectados: $($InfoProg.Total) (detalle completo en reporte HTML)." "OK"
        } else {
            Write-Log "No se encontraron programas en las claves de desinstalación." "WARN"
        }
    } catch { Write-Log "Error consultando programas instalados: $_" "WARN" }

    # 13. Resumen Ejecutivo en Consola + Exportar Reporte HTML Unificado y abrirlo
    Write-Host "`n==========================================================" -ForegroundColor Cyan
    Write-Host " RESUMEN RÁPIDO: $EtiquetaMaquina" -ForegroundColor White
    Write-Host " - RAM: $($DatosReporte.RamInfo)" -ForegroundColor Gray
    Write-Host " - Drivers con falla: $($DatosReporte.DriversFalla.Count) | Servicios detenidos: $($DatosReporte.ServiciosDetenidos.Count)" -ForegroundColor Gray
    Write-Host " - Procesos Temp/AppData: $($DatosReporte.Procesos.Count) | Programas: $($DatosReporte.TotalProgramas)" -ForegroundColor Gray
    Write-Host "==========================================================" -ForegroundColor Cyan

    try {
        $RutaUnificado = Export-DiagnosticoUnificadoHtml -EtiquetaEquipo $EtiquetaMaquina -Datos $DatosReporte
        Write-Log "Reporte HTML unificado guardado en: $RutaUnificado" "OK"
        if (Test-Path $RutaUnificado) {
            Start-Process -FilePath $RutaUnificado
            Write-Log "Abriendo reporte HTML unificado en el navegador..." "OK"
        }
    } catch {
        Write-Log "No se pudo generar o abrir el reporte HTML unificado: $_" "WARN"
    }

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

        $Amenazas = @(Get-MpThreatDetection -ErrorAction SilentlyContinue | Where-Object { $_.ThreatStatusID -in 1, 2 })
        if ($Amenazas.Count -gt 0) {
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
        Write-Host "  [1] Diagnóstico Completo (Hardware, Red, Consumo, Servicios, Apps)" -ForegroundColor Green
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
