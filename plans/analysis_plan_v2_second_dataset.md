# Second dataset: plan fixed 30 December 2026, before any LID-DS file was opened

**Data.** LID-DS 2021 (Leipzig University): system calls of single victim containers, 15 attack scenarios, many recordings each, with exploit times recorded by the authors.

**Question.** Do the shortcuts and the clock error found in the Flora and Antunes data also occur in a dataset from another group? If not, that is reported.

**Tests, in this order.**
1. Attack start relative to recording start: spread, and AUROC of a time-only score.
2. Clock agreement between system calls and the recorded exploit time or network data, by first activity after the exploit.
3. One-line rule (program start in a container that had none in its calibration period) against a random forest and an isolation forest, holding out whole scenarios. Same features, windows, threshold rule and metrics as plan v1.
4. The share of attack recordings with no program start.
5. STIDE from the authors' library, with its published settings, if it runs on the data as supplied.
6. Null label control and random loss of 50% and 90% of calls.

**Scenarios.** All that can be obtained. If size forces a choice, the smallest five by file size, chosen before opening them.

**Also added to plan v1 after its first results, and marked so in the paper.** Second estimate of the clock error from the first request; false alarms on the 15.8 GB attack-free archive; program-start calls removed.
