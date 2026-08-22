# ============================================================
# Detection v2 - Repeated Failed Interactive Logons
#                with Authentication Context
#
# Hypothesis:
# Repeated failed interactive logons for the same account
# and source within a short period may warrant investigation.
#
# Detection logic:
# - Windows Security Event ID 4625
# - Logon Type 2 (Interactive)
# - Group by Account + Source Address + Logon Type
# - At least 5 failures within 30 seconds
#
# Enrichment:
# - Look for Event ID 4624 for the same account/context
#   within 60 seconds after the final failed logon.
#
# Important:
# A subsequent successful login does NOT automatically make
# the activity benign. It is additional context for triage.
#
# These thresholds were derived from a small controlled lab
# and are NOT production recommendations.
# ============================================================


param(
    [string]$DatasetPath = (
        Join-Path $PSScriptRoot "..\data\authentication-events.csv"
    )
)


# -----------------------------
# Configuration
# -----------------------------

$FailureThreshold        = 5
$FailureWindowSeconds    = 30
$SuccessLookaheadSeconds = 60


# -----------------------------
# Load Dataset
# -----------------------------

if (-not (Test-Path $DatasetPath)) {
    Write-Error "Dataset not found: $DatasetPath"
    exit
}

$Dataset = Import-Csv $DatasetPath | ForEach-Object {

    $_.TimeCreated = [datetime]$_.TimeCreated

    $_
}


# -----------------------------
# Select Authentication Events
# -----------------------------

$AuthEvents = @(
    $Dataset |
        Where-Object {
            $_.EventID -in @('4624', '4625') -and
            $_.LogonType -eq '2'
        } |
        Sort-Object TimeCreated
)


$FailedLogons = @(
    $AuthEvents |
        Where-Object {
            $_.EventID -eq '4625'
        }
)


Write-Host ""
Write-Host "Detection v2"
Write-Host "------------"
Write-Host "Failure threshold : $FailureThreshold"
Write-Host "Failure window    : $FailureWindowSeconds seconds"
Write-Host "Success lookahead : $SuccessLookaheadSeconds seconds"
Write-Host "Failed events     : $($FailedLogons.Count)"
Write-Host ""


# -----------------------------
# Detection Logic
# -----------------------------

$Alerts = @()


# Group failures by:
# Account + Source Address + Logon Type

$Groups = $FailedLogons |
    Group-Object {
        "$($_.Account)|$($_.SourceAddress)|$($_.LogonType)"
    }


foreach ($Group in $Groups) {

    $AccountEvents = @(
        $Group.Group |
        Sort-Object TimeCreated
    )

    if ($AccountEvents.Count -eq 0) {
        continue
    }


    $Anchor = $AccountEvents[0]

    $Account       = $Anchor.Account
    $SourceAddress = $Anchor.SourceAddress
    $LogonType     = $Anchor.LogonType


    for ($i = 0; $i -lt $AccountEvents.Count; $i++) {

        $WindowStart = $AccountEvents[$i].TimeCreated
        $WindowEnd   = $WindowStart.AddSeconds(
            $FailureWindowSeconds
        )


        $FailuresInWindow = @(
            $AccountEvents |
                Where-Object {
                    $_.TimeCreated -ge $WindowStart -and
                    $_.TimeCreated -le $WindowEnd
                }
        )


        if ($FailuresInWindow.Count -ge $FailureThreshold) {

            $FirstFailure = $FailuresInWindow[0].TimeCreated
            $LastFailure  = $FailuresInWindow[-1].TimeCreated

            $ObservedSeconds = [int](
                $LastFailure - $FirstFailure
            ).TotalSeconds


            # -----------------------------
            # Look for a successful logon
            # after the final failure
            # -----------------------------

            $SuccessWindowEnd = $LastFailure.AddSeconds(
                $SuccessLookaheadSeconds
            )


            $SuccessAfterFailures = $AuthEvents |
                Where-Object {

                    $_.EventID -eq '4624' -and

                    $_.Account -eq $Account -and

                    $_.SourceAddress -eq $SourceAddress -and

                    $_.LogonType -eq $LogonType -and

                    $_.TimeCreated -gt $LastFailure -and

                    $_.TimeCreated -le $SuccessWindowEnd

                } |
                Sort-Object TimeCreated |
                Select-Object -First 1


            # -----------------------------
            # Interpret additional context
            # -----------------------------

            if ($SuccessAfterFailures) {

                $SecondsToSuccess = [int](
                    $SuccessAfterFailures.TimeCreated -
                    $LastFailure
                ).TotalSeconds

                $SuccessObserved = $true

                $Assessment =
                    "Repeated failures followed by successful authentication"

                $Triage =
                    "Contextual review"

            }
            else {

                $SecondsToSuccess = $null

                $SuccessObserved = $false

                $Assessment =
                    "Repeated failures with no immediate successful authentication"

                $Triage =
                    "Higher-priority review"
            }


            # -----------------------------
            # Create Alert
            # -----------------------------

            $Alerts += [PSCustomObject]@{

                Rule =
                    "Repeated Failed Interactive Logons v2"

                Account =
                    $Account

                SourceAddress =
                    $SourceAddress

                LogonType =
                    $LogonType

                FailureCount =
                    $FailuresInWindow.Count

                FirstFailure =
                    $FirstFailure

                LastFailure =
                    $LastFailure

                ObservedSeconds =
                    $ObservedSeconds

                SuccessObserved =
                    $SuccessObserved

                SuccessTime =
                    if ($SuccessAfterFailures) {
                        $SuccessAfterFailures.TimeCreated
                    }
                    else {
                        $null
                    }

                SecondsToSuccess =
                    $SecondsToSuccess

                Assessment =
                    $Assessment

                Triage =
                    $Triage
            }


            # One alert per matching account/source cluster
            # for this simple lab implementation.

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

    Write-Host "No activity matched Detection v2."
}