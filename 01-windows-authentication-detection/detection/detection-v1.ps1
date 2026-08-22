# ============================================================
# Detection v1 - Repeated Failed Interactive Logons
#
# Hypothesis:
# Repeated failed interactive logons for the same account
# within a short period may warrant investigation.
#
# Detection logic:
# - Windows Security Event ID 4625
# - Logon Type 2 (Interactive)
# - Group failures by account
# - At least 5 failures within 30 seconds

# NOTE:
# This threshold was derived from a small controlled lab
# and is NOT intended as a production recommendation.
# ============================================================

param(
    [string]$DatasetPath = (
        Join-Path $PSScriptRoot "..\data\authentication-events.csv"
    )
)

# -----------------------------
# Configuration
# -----------------------------

$FailureThreshold = 5
$WindowSeconds    = 30


# -----------------------------
# Load Dataset
# -----------------------------

if (-not (Test-Path $DatasetPath)) {
    Write-Error "Dataset not found: $DatasetPath"
    exit
}

$Dataset = Import-Csv $DatasetPath | ForEach-Object {

    # Convert CSV timestamp back into a DateTime object
    $_.TimeCreated = [datetime]$_.TimeCreated

    $_
}


# -----------------------------
# Select Failed Interactive Logons
# -----------------------------

$FailedLogons = $Dataset |
    Where-Object {
        $_.EventID -eq '4625' -and
        $_.LogonType -eq '2'
    } |
    Sort-Object TimeCreated


Write-Host ""
Write-Host "Detection v1"
Write-Host "------------"
Write-Host "Threshold: $FailureThreshold failures within $WindowSeconds seconds"
Write-Host "Failed events analyzed: $($FailedLogons.Count)"
Write-Host ""


# -----------------------------
# Detection Logic
# -----------------------------

$Alerts = @()

foreach ($AccountGroup in ($FailedLogons | Group-Object Account)) {

    $AccountEvents = @(
        $AccountGroup.Group |
        Sort-Object TimeCreated
    )

    for ($i = 0; $i -lt $AccountEvents.Count; $i++) {

        $WindowStart = $AccountEvents[$i].TimeCreated
        $WindowEnd   = $WindowStart.AddSeconds($WindowSeconds)

        $EventsInWindow = @(
            $AccountEvents |
            Where-Object {
                $_.TimeCreated -ge $WindowStart -and
                $_.TimeCreated -le $WindowEnd
            }
        )

        if ($EventsInWindow.Count -ge $FailureThreshold) {

            $FirstFailure = $EventsInWindow[0].TimeCreated
            $LastFailure  = $EventsInWindow[-1].TimeCreated

            $ObservedSeconds = [int](
                $LastFailure - $FirstFailure
            ).TotalSeconds

            $Alerts += [PSCustomObject]@{
                Rule            = "Repeated Failed Interactive Logons"
                Account         = $AccountGroup.Name
                FailureCount    = $EventsInWindow.Count
                FirstFailure    = $FirstFailure
                LastFailure     = $LastFailure
                ObservedSeconds = $ObservedSeconds
                Threshold       = "$FailureThreshold failures / $WindowSeconds seconds"
                Action          = "Flag for investigation"
            }

            # Stop after the first matching window for this account
            break
        }
    }
}


# -----------------------------
# Display Results
# -----------------------------

if ($Alerts.Count -gt 0) {

    Write-Host "Detection triggered."
    Write-Host ""

    $Alerts | Format-List

}
else {

    Write-Host "No activity matched Detection v1."
}