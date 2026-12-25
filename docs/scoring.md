# Scoring

VIGILO computes two scores. The **Risk Score** ranks one finding. The **Exposure Score** grades an organization. Both are defined in `packages/shared/src/scoring.ts`, and this page describes that code exactly.

## Risk Score

The Risk Score runs from 0 to 100. It is additive, so every point comes from one named factor, and each finding shows its factor breakdown.

| Factor | Max Points | What It Measures |
|---|---|---|
| Severity | 40 | Highest CVSS base score of v4 and v3.1, multiplied by 4 |
| Threat | 35 | CISA KEV listing, public exploit, and EPSS probability band |
| SSVC Decision | 10 | Act 10, Attend 6, Track* 3, Track 0 |
| Asset Criticality | 10 | (Criticality minus 1) multiplied by 2.5 |
| Exposure | 5 | Internet-facing asset adds 5 |

The five maximums add up to 100. The total is rounded to a whole number and capped at 100.

### Severity (0 To 40)

- If the finding has a CVSS score, the base is the higher of the CVSS v4 and CVSS v3.1 base scores. If only one is present, that one is used.
- Points are the base multiplied by 4, rounded to one decimal place. A base of 10.0 gives the maximum of 40.
- If there is no CVSS score, the scanner severity is mapped to a fallback base: critical 9.5, high 7.5, medium 5.0, low 2.5, info 0. That gives 38, 30, 20, 10 or 0 points.

### Threat (0 To 35)

| Signal | Points |
|---|---|
| Listed in CISA KEV | 20 |
| Public exploit available, counted only when the finding is not in KEV | 8 |
| EPSS 0.5 or higher | 15 |
| EPSS 0.1 or higher, below 0.5 | 10 |
| EPSS 0.01 or higher, below 0.1 | 5 |
| EPSS 0.001 or higher, below 0.01 | 2 |
| EPSS below 0.001, or no EPSS data | 0 |

The three signals add up, and the total is capped at 35. A finding with KEV and EPSS 0.42 scores 20 + 10 = 30 threat points.

### SSVC Decision (0 To 10)

VIGILO applies a simplified SSVC deployer tree. It is inspired by the CISA SSVC method and implemented independently. It picks one decision, and the decision sets the points:

| Decision | Points |
|---|---|
| Act | 10 |
| Attend | 6 |
| Track* | 3 |
| Track | 0 |

The inputs are:

- **Exploitation.** `active` when the finding is in KEV. `poc` when a public exploit exists or EPSS is 0.1 or higher. Otherwise `none`.
- **Automatable.** With a CVSS v4 vector: attack vector N, privileges required N, user interaction N, and attack requirements not P. Without v4 but with a v3.1 vector: attack vector N, privileges required N, user interaction N, and attack complexity L. Otherwise no.
- **Technical Impact.** `total` when the confidentiality and integrity impacts are both High (v4 fields VC and VI, or v3.1 fields C and I). Otherwise `partial`. With no vector, `total` when the base score is 9 or higher.
- **Mission Prevalence.** From asset criticality: 4 or 5 is `high`, 3 is `medium`, 1 or 2 is `low`.

The decision tree:

| Exploitation | Automatable And Total Impact | Exactly One Of Automatable Or Total Impact | Neither |
|---|---|---|---|
| `active` | Act | Act if mission is high, otherwise Attend | Attend |
| `poc` | Attend if mission is high, otherwise Track* | Track* | Track |
| `none` | Track* if mission is high, otherwise Track | Track | Track |

### Asset Criticality (0 To 10)

Criticality is rounded and clamped to the range 1 to 5. A missing value counts as 3. The points are (criticality minus 1) multiplied by 2.5, so criticality 1 gives 0, 2 gives 2.5, 3 gives 5, 4 gives 7.5 and 5 gives 10.

### Exposure (0 To 5)

An internet-facing asset adds 5 points. An internal asset adds 0.

### Risk Bands

| Score | Band |
|---|---|
| 80 to 100 | Critical |
| 60 to 79 | High |
| 40 to 59 | Medium |
| 1 to 39 | Low |
| 0 | Info |

### Worked Example

A finding for CVE-2021-44228 (CVSS v3.1 9.8, vector AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H, in CISA KEV, EPSS 94%) on an internet-facing asset with criticality 4:

| Factor | Points | Why |
|---|---|---|
| Severity | 39.2 | 9.8 x 4 |
| Threat | 35 | KEV 20 + EPSS band 15 = 35 (cap 35) |
| SSVC Decision | 10 | Act: exploitation active, automatable yes, impact total, mission high |
| Asset Criticality | 7.5 | (4 - 1) x 2.5 |
| Exposure | 5 | Internet-facing |

Total 96.7, rounded to **97, band Critical**.

The worked values were checked by running `computeRisk` from `packages/shared` with these inputs.

## Exposure Score

The Exposure Score describes one organization. It runs from 0 (worst) to 100 (best) and is graded from A to F.

The calculation uses the open findings only (New, Open and Reopened):

1. **Pressure.** Only the severe tail counts. For each open finding with a Risk Score above 40, take (score minus 40) divided by 60 and square it. Findings at 40 or below add nothing. Add the squares together, then divide by the number of assets (at least 1). A handful of severe findings moves the grade; a long list of low and medium findings does not.
2. **Base.** `base = 100 * exp(-pressure / 4)`.
3. **Penalty.** Open KEV findings past their remediation target (the finding's due date from your SLA targets) subtract `10 * overdueKev / assets` points, capped at 15.
4. **Score.** `score = max(0, round(base - penalty))`.

The tuning constants live in `EXPOSURE_TUNING` in `scoring.ts`.

### Grades

| Score | Grade |
|---|---|
| 90 to 100 | A |
| 80 to 89 | B |
| 70 to 79 | C |
| 60 to 69 | D |
| 0 to 59 | F |

### Worked Example

An organization has three open findings with Risk Scores 90, 50 and 20, spread over 2 assets. One open KEV finding is past its due date.

1. Tail terms: ((90 - 40) / 60)^2 = 0.694, ((50 - 40) / 60)^2 = 0.028, and 20 adds 0. Sum = 0.722.
2. Pressure: 0.722 divided by 2 assets = 0.361.
3. Base: 100 * exp(-0.361 / 4) = 91.37.
4. Penalty: 10 * 1 / 2 = 5.
5. Score: round(91.37 - 5) = **86, grade B**.

The worked values were checked by running `computeExposure` from `packages/shared`.

Each computed Exposure Score is stored in the exposure history, which the overview dashboard uses for its 90-day trend.

## Other Defaults

- SLA targets (days to fix, used for compliance): critical 15, high 30, medium 90, low 180. Tenants can override them with `PUT /sla-targets`.
- The score weights are in `RISK_WEIGHTS` in `scoring.ts`. Changing them changes the scores of existing findings when they are recomputed, so treat weight changes as a breaking change and note them in the changelog.
