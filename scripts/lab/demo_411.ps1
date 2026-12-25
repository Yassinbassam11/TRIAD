# CNC 411 video, Hamza's parts (docs/blue/DEMO_411_HAMZA.md). One step per run, so nothing is typed while recording.
#   powershell -ExecutionPolicy Bypass -File scripts\lab\demo_411.ps1 -Step A2
# B1 changes the firewall only when SOAR_ALLOW_EXECUTE=true in .env. -DryRun shows the plan and changes nothing.
param(
    [Parameter(Mandatory)][ValidateSet('A2', 'A3', 'A4', 'B1', 'B3', 'B4', 'B4-Rollback')][string]$Step,
    [string]$Python = '.\.venv\Scripts\python.exe',
    [switch]$DryRun
)
$Attacker = '10.10.30.50'
$LastAction = Join-Path $env:TEMP 'triad-demo-action.txt'      # the ID of B1, so B4-Rollback undoes exactly that block
Set-Location (Join-Path $PSScriptRoot '..\..')

function Invoke-Sql([string]$Sql) {
    $Sql | docker compose exec -T postgres sh -c 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -P pager=off'
}
function Invoke-Soar([string[]]$Arguments) {
    # The log lines go to stderr; only the result line is shown.
    docker compose exec -T blue-soar python -m blue.soar @Arguments 2>$null
}

$mode = if ($DryRun) { @() } else { @('--execute') }
switch ($Step) {
    'A2' { & $Python scripts\preflight.py --exercise }
    'A3' { Invoke-Sql 'SELECT source, count(*) AS events FROM blue.events GROUP BY source ORDER BY events DESC;' }
    'A4' {
        Invoke-Sql @'
SELECT * FROM (
    SELECT DISTINCT ON (source, host_id) timestamp_utc::timestamp(0) AS time_utc, source, host_id,
           event->>'action' AS action, asset_id, event->>'criticality_tier' AS tier
    FROM blue.events WHERE asset_id IS NOT NULL AND event->>'action' IS NOT NULL
    ORDER BY source, host_id, timestamp_utc DESC
) AS newest ORDER BY tier, time_utc DESC LIMIT 12;
'@
    }
    'B1' {
        $line = Invoke-Soar (@('block_ip', $Attacker, '--adapter', 'opnsense', '--by', 'policy-gate',
                '--reason', 'demo: password spraying') + $mode)
        $line
        if ("$line" -match '(ACT-\S+) contained') { $Matches[1] | Set-Content -Encoding ascii $LastAction }
    }
    'B3' {
        Invoke-Soar (@('block_ip', '10.10.20.10', '--adapter', 'opnsense', '--by', 's.analyst',
                '--reason', 'demo: domain controller') + $mode)
    }
    'B4' {
        Invoke-Sql @'
SELECT logged_at::timestamp(0) AS time_utc, action_id, step, status, requested_by, reason
FROM blue.soar_actions WHERE logged_at > now() - interval '30 minutes' ORDER BY id;
'@
    }
    'B4-Rollback' {
        if (-not (Test-Path $LastAction)) { Write-Host 'No block from step B1 to undo.' -ForegroundColor Red; exit 1 }
        Invoke-Soar @('block_ip', $Attacker, '--adapter', 'opnsense', '--by', 's.analyst', '--reason', 'demo: rollback',
            '--action-id', (Get-Content $LastAction), '--rollback')
        if ($LASTEXITCODE -eq 0) { Remove-Item $LastAction }
    }
}
exit $LASTEXITCODE
