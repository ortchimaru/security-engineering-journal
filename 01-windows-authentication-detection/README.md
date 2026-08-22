# Windows Authentication Detection Lab
A controlled Windows 11 lab to explore how failed-logon telemetry can be converted into a simple detection, enriched with surrounding authentication context.

## Overview
This project explores Windows authentication telemetry in a small controlled lab. I created a few local authentication scenarios, examined the resulting Windows Security events, extracted fields that were relevant using PowerShell, and used the resulting dataset to build and test a repeated-failed-logon detector.

The first version of the detection was based on failure frequency in a time window. I then made a separate validation dataset to test its behavior and see what it couldn't do. With those results in hand, I built a second version that kept the original detection logic while adding surrounding authentication context to support triage.

This project was not about creating a production-ready detection rule, but about walking through the detection engineering process from raw telemetry to hypothesis, validation, tuning, and documented limitations.

## Research Question
**How much context is needed before repeated failed Windows logons become worth investigating?**

## Lab Environment
- Windows 11 virtual machine
- Local Windows test accounts
- Windows Security Event Log
- Event Viewer
- PowerShell
- Logon auditing enabled for both Success and Failure
- Local interactive authentication only

All authentication activity was generated manually using accounts created specifically for the lab.

## Telemetry Examined
The investigation focused primarily on the following Windows Security events:

| Event ID | Meaning | Use in this project |
|---|---|---|
| 4624 | Successful logon | Used to identify successful authentication following failed attempts |
| 4625 | Failed logon | Primary telemetry used for the repeated-failure detection |
| 4740 | Account lockout | Unexpectedly seen during validation while the Windows lockout policy was in effect |

The controlled authentication scenarios primarily produced **Logon Type 2**, representing local interactive logons.

## Methodology
The project was completed in the following stages:

1. Enabled and verified auditing of Windows logon
2. Developed controlled authentication scenarios using local test accounts.
3. Event Viewer - manually checked for Event IDs 4624 and 4625.
4. Analyzed the account, logon type, source address, status and substatus fields.
5. Reconstructed authentication sequences from event timestamps.
6. Extracted & normalized relevant events via PowerShell.
7. Cross-checked the automated extraction against the manually identified events.
8. Built Detection v1 on the basis of a failure-count and time-window hypothesis.
9. Developed an independent validation dataset to evaluate the rule on new scenarios.
10. Identified limitations on threshold, timing and context.
11. Built Detection v2 to add successful-logon correlation and additional authentication context.
12. Documented remaining limitations and the interaction with Windows account-lockout controls.

## Controlled Scenarios
Five controlled scenarios were created to compare different authentication patterns.

| Scenario | Activity | Observed pattern |
|---|---|---|
| A | Successful login only | 4624 |
| B | 1 failed login followed by success | 4625 -> 4624 |
| C | 3 failed logins followed by success | 4625 × 3 -> 4624 |
| D | 5 failed logins with no immediate success | 4625 × 5 |
| E | 3 failed logins against a second test account | 4625 × 3 |

The original experiment produced **15 relevant authentication events**.

A key observation was that the individual 4625 events were nearly identical across the failure scenarios. The useful differences appeared when the events were viewed as sequences and compared using factors such as frequency, timing, account identity, and whether a successful authentication followed.

![Structured authentication telemetry](visuals/03-structured-telemetry.png)

## Structured Telemetry Extraction
The Security log was reviewed manually, and PowerShell was used to query Event IDs 4624 and 4625, analyze the XML event data, select the relevant fields, and convert the events to structured objects.

The retained fields included:
- Timestamp
- Event ID
- Account
- Account domain
- Logon type
- Workstation
- Source address
- Source port
- Status
- Substatus
- Logon process
- Authentication package
- Process ID
- Process name

Then the extracted events were filtered down to the lab accounts and local interactive logons.

Manual review identified **15 relevant events**. PowerShell extraction independently returned the same **15 events**. This provided a reproducible dataset for the detection analysis.

## Detection v1
Detection v1 was based on a simple hypothesis: repeated failed interactive logons for the same account within a short period may be worth investigating.

The rule used the following conditions:

- Event ID = 4625
- Logon Type = 2
- Group failures by account
- At least 5 failed logons
- Within a 30-second window

If these conditions were met, the activity was flagged for investigation.

The threshold was chosen from the controlled dataset rather than treated as a general Windows security recommendation. Scenario C produced three rapid failures followed by a successful login, while Scenario D produced five failures within 18 seconds with no immediate successful login.

When Detection v1 was tested against the original dataset, it identified Scenario D:

- Account: `labuser`
- Failure count: 5
- First failure: `09:57:56`
- Last failure: `09:58:14`
- Observed span: 18 seconds
- Result: Flag for investigation

This confirmed that the rule correctly implemented the initial hypothesis, but it did not yet show whether the rule would behave well on authentication patterns it had not been designed around.

## Validation
To avoid evaluating Detection v1 only against the same data used to design it, I generated a separate validation dataset with new authentication scenarios.

| Scenario | Activity | Detection v1 result |
|---|---|---|
| F | 5 failures in 14 seconds, followed by success 5 seconds later | Triggered |
| G | 4 failures in 6 seconds, no immediate success | No match |
| H | 6 failures across 51 seconds | No match |
| I | 3 failures against `labuser3` and 3 against `labuser4` within approximately 10 seconds | No match |

The validation scenarios exposed several characteristics of the rule.

**Scenario F** satisfied the same failure threshold as Scenario D, so Detection v1 triggered. However, a successful Event 4624 occurred only five seconds after the final failure. The rule had no mechanism to include that information in its output.

**Scenario G** demonstrated the effect of a hard count threshold. Four failures occurred very quickly, but because the threshold required five, the rule did not match.

**Scenario H** demonstrated the effect of the time window. Although six failed logons were recorded, they were spread across 51 seconds and no rolling 30-second period contained five failures.

**Scenario I** validated the decision to group failures by account. Six failures occurred in a short period overall, but they were divided equally between two different accounts. Neither account on its own reached the threshold, so the rule was not triggered.

These tests showed that the detector works as intended, but they also showed the limitations of using failure count and timing as the only indicators of what is happening around the authentication activity.

## Unexpected Finding: Account Lockout

During validation, an unexpected Windows account-lockout event occurred.

The local account policy was configured as follows:

- Lockout threshold: 10 failed attempts
- Lockout duration: 10 minutes
- Lockout observation window: 10 minutes

At `15:30:43` in Scenario H, Windows generated **Event ID 4740**, indicating that the `labuser` account had been locked out.

This was useful because the 30 second detection rule did not fit Scenario H while Windows’ own preventive control still intervened.

The observation highlighted an important distinction between detection and prevention: a custom detection rule and an operating-system security control can respond differently to the same sequence because they use different logic, thresholds, and time windows.

The exact set of previous authentication failures that contributed to the Windows lockout counter was not inferred solely from the scenario notes. Event 4740 is therefore documented here as an observed environmental control rather than incorporated directly into the detection logic.

## Detection v2
Validation Scenario F showed the main limitation I wanted to address in Detection v2.

Detection v1 correctly identified five rapid failures, but it treated Scenario D and Scenario F the same even though their surrounding authentication sequences were different:

- Scenario D: 5 failures with no immediate successful authentication
- Scenario F: 5 failures followed by successful authentication 5 seconds later

Detection v2 retained the original repeated-failure threshold but added more authentication context.

The updated logic uses:

- Event ID 4625
- Logon Type 2
- Same account
- Same source address
- At least 5 failures within 30 seconds
- A 60-second lookahead for Event ID 4624 matching the same account and authentication context

A successful authentication does **not** suppress the detection. It is treated as additional information for triage.

When tested against Scenario D, Detection v2 produced:

- Failure count: 5
- Observed span: 18 seconds
- Success observed: `False`
- Triage: **Higher-priority review**

When tested against Scenario F, it produced:

- Failure count: 5
- Observed span: 14 seconds
- Success observed: `True`
- Time to success: 5 seconds
- Triage: **Contextual review**

The purpose of v2 was therefore not to classify one sequence as malicious and the other as benign. Instead, it preserved the original detection while providing additional context that could help an analyst decide how the activity should be investigated.

![Detection context comparison](visuals/01-detection-context.png)

## Results
The final results are summarized below.

| Scenario | Authentication pattern | v1 | v2 interpretation |
|---|---|---|---|
| D | 5 failures in 18 sec, no immediate success | Triggered | Higher-priority review |
| F | 5 failures in 14 sec, success after 5 sec | Triggered | Contextual review |
| G | 4 failures in 6 sec | No match | No match |
| H | 6 failures in 51 sec, account lockout observed | No match | No match |
| I | 3 failures each across two accounts | No match | No match |

Detection v2 did not attempt to eliminate all of the limitations found during validation. Scenarios G and H remain examples of how count and time-window choices affect coverage.

The main improvement was that when the repeated-failure threshold was reached, the detector could provide additional authentication context rather than returning the same result for every matching sequence.

![Detection v1 and v2 results](visuals/02-detection-results.png)
## Key Findings
* 4625 failures in individual events were not very meaningful in themselves.
* The activity was more straightforward with the addition of failure count, timing, account grouping, and surrounding successful logons.
* Detection v1 detected repeated failures, detection v2 added authentication context to help with triage.
* Windows account lockout shows that preventative controls can be different from custom detection logic.

The main thing is that it was easy to spot failed logons, it was harder to figure out when the pattern was worth investigating, and more context was necessary.

## Limitations
This was meant to be a small project and has the following limitations:

- The experiment was performed on a single virtual machine running Windows 11.
- Only tested with local Windows accounts.
- The investigation was of local interactive Logon Type 2 activity.
- The datasets were small and manually generated.
- The 5-failure / 30-second threshold was derived from the controlled lab and is not a production recommendation.
- The 60-second successful-logon lookahead was also selected for the lab rather than from an enterprise authentication baseline.
- No Active Directory environment was used.
- Remote authentication scenarios were not tested.
- No SIEM platform was used.
- Event ID 4740 was observed and documented but was not incorporated into Detection v2.
- Detection v2 still does not address every threshold or time-window limitation identified during validation.

The detection logic should therefore be treated as an educational detection-engineering exercise rather than a production security control.

## Repository Structure

```text
01-windows-authentication-detection/
│
├── README.md
│
├── data/
│   ├── authentication-events.csv
│   ├── authentication-events-labeled.csv
│   ├── validation-events.csv
│   └── validation/
│       ├── scenario-f.csv
│       ├── scenario-g.csv
│       ├── scenario-h.csv
│       └── scenario-i.csv
│
├── detection/
│   ├── detection-v1.ps1
│   └── detection-v2.ps1
│
├── evidence/
│   ├── audit-policy.png
│   ├── event-4624.png
│   ├── event-4625.png
│   └── event-4740-lockout.png
│
└── visuals/
    ├── 01-detection-context.png
    ├── 02-detection-results.png
    └── 03-structured-telemetry.png
```       
## Usage
The PowerShell scripts use the CSV datasets included in this repository.

Run Detection v1 against the original dataset:

```powershell
.\detection\detection-v1.ps1
```

Run Detection v2:

```powershell
.\detection\detection-v2.ps1
```

To test a specific validation scenario, provide its dataset using `DatasetPath`:

```powershell
.\detection\detection-v2.ps1 `
    -DatasetPath ".\data\validation\scenario-f.csv"
```

The same command can be used with Scenarios G, H, and I by changing the CSV filename.

> The included thresholds were created for this controlled lab and are not production recommendations.

## References

- [Microsoft Learn — Audit Logon](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-logon)
- [Microsoft Learn — 4624(S): An account was successfully logged on](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4624)
- [Microsoft Learn — 4625(F): An account failed to log on](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4625)
- [Microsoft Learn — 4740(S): A user account was locked out](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4740)