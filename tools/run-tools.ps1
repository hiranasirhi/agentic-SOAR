# tools/run-tools.ps1 - evaluation and one-time setup tasks (not daily startup; see start.ps1)
#
#   .\tools\run-tools.ps1 -Task evaluate-full       # 12 scenarios through the LLM orchestrator
#   .\tools\run-tools.ps1 -Task evaluate-baseline   # same scenarios through the rule-based dispatcher
#   .\tools\run-tools.ps1 -Task metrics             # precision / recall / F1 + MTTD / MTTR per mode
#   .\tools\run-tools.ps1 -Task self-healing        # kill each agent, measure watchdog recovery time
#   .\tools\run-tools.ps1 -Task mode-full           # make sure the orchestrator (not baseline) is live
#   .\tools\run-tools.ps1 -Task bench -Fixtures lab -Repeats 3 [-LinuxHost linux-sim] [-Label full]
#                                                   # replay benchmark (tools/benchmark): MTTD/MTTR stages, P/R/F1
#   .\tools\run-tools.ps1 -Task labsim              # start the lab-sim Linux victim (deploy/labsim)
#
# harness.py switches modes itself (mode_control.py) through the Docker socket,
# so no manual orchestrator/baseline juggling is needed.

param(
    [Parameter(Mandatory=$true)]
    [ValidateSet("es-init", "build", "evaluate-full", "evaluate-baseline", "metrics", "self-healing", "mode-full", "mode-baseline", "bench", "labsim")]
    [string]$Task,
    [string]$Scenarios = "all",
    [string]$Agent = "all",
    [int]$Repeats = 1,
    [string]$Batch = "",          # metrics: one run_batch_id
    [string]$Compare = "",        # metrics: "<full_batch_id> <baseline_batch_id>"
    [string]$Fixtures = "lab",    # bench: lab | legacy
    [string]$LinuxHost = "",      # bench: e.g. linux-sim
    [string]$Label = "run"        # bench: result file prefix
)

Set-Location $PSScriptRoot\..

switch ($Task) {
    "es-init" {
        docker compose --profile tools run --rm es-init
    }
    "build" {
        docker compose --profile tools build evaluation baseline-dispatcher
        # create (not start) the baseline container so mode_control can start/stop it
        docker compose --profile tools up --no-start baseline-dispatcher
    }
    "evaluate-full" {
        docker compose --profile tools up --no-start baseline-dispatcher
        docker compose --profile tools run --rm evaluation python harness.py --mode full --scenarios $Scenarios
    }
    "evaluate-baseline" {
        docker compose --profile tools up --no-start baseline-dispatcher
        docker compose --profile tools run --rm evaluation python harness.py --mode baseline --scenarios $Scenarios
        Write-Host "Switching back to full mode..." -ForegroundColor Yellow
        docker compose --profile tools run --rm evaluation python mode_control.py full
    }
    "metrics" {
        if ($Compare) {
            $ids = $Compare.Split(" ")
            docker compose --profile tools run --rm evaluation python compute_metrics.py --compare $ids[0] $ids[1]
        } else {
            docker compose --profile tools run --rm evaluation python compute_metrics.py --run-batch-id $Batch
        }
    }
    "self-healing" {
        docker compose --profile tools run --rm evaluation python measure_self_healing.py --agent $Agent --repeats $Repeats
    }
    "mode-full" {
        docker compose --profile tools run --rm evaluation python mode_control.py full
    }
    "mode-baseline" {
        docker compose --profile tools up --no-start baseline-dispatcher
        docker compose --profile tools run --rm evaluation python mode_control.py baseline
    }
    "bench" {
        $extra = @()
        if ($LinuxHost) { $extra += @("--linux-host", $LinuxHost) }
        docker compose --profile tools run --rm bench --fixtures $Fixtures --repeat $Repeats --benign --label $Label @extra
    }
    "labsim" {
        if (-not (Test-Path secrets\labsim_ed25519)) { ssh-keygen -t ed25519 -N '""' -C protego-labsim -f secrets\labsim_ed25519 }
        docker compose --profile labsim up -d --build linux-sim
        Write-Host "Add VM_INVENTORY_EXTRA for linux-sim to .env (see deploy/labsim/README.md), then: docker compose up -d" -ForegroundColor Yellow
    }
}

Write-Host "`nDone." -ForegroundColor Green
