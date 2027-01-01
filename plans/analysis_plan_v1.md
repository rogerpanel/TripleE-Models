# Analysis plan v1, fixed 30 December 2026 before any detection score was computed

**Data.** Flora and Antunes, Microservice Intrusion Detection Dataset (sample version 0.0.1), 10.5281/zenodo.10655126, CC BY 4.0. DeathStarBench Social Network. 64 attack runs (4 scenarios x 8 exploits x 2 repeats) and 8 runs without attack (4 x 2). About 30 minutes per run. System calls of two nodes, and the client's request log. No request traces, no pod metrics.

**Seen before fixing this plan (metadata only).** Every attack run has one attack. In the records checked it starts about 15 minutes after the recorded start and lasts 1 to 7 seconds. The target is always a pod of the service nginx-thrift. Attack runs date from November 2023 and the runs without attack from June 2023. In most runs of scenario 1 the interval is given in whole seconds. These are possible shortcuts and are treated as such below.

**Question.** Do intrusion detection results on multi-source telemetry survive clock error and controls for artefacts? Not a ranking of detectors; the data authors published one (10.1016/j.jss.2024.112142).

**Unit.** One decision every 5 s per run, from the last 5 s of system calls (1 s counts) and the client log, joined as of the decision time. Detectors score each container; the run's score is the maximum over containers.

**Labels.** Positive if the window overlaps the recorded attack interval. The 60 s after the attack are not scored, since its after-effects are neither clean nor labelled; results with them counted as negatives are also reported. The first two windows of each file are never scored.

**Features.** Per container: log counts of system calls by name, failed calls, number of different calls, calls never seen for that service in training. Normalised with the container's own first 5 minutes. Client: request rate, failures, median duration. No time, date, pod name or service name as a feature.

**Detectors.** (1) one-line rule: a program start (execve) in a container that had none in its first 5 minutes; (2) unseen-call count; (3) isolation forest on benign data; (4) random forest; (5) logistic regression. A published detector from its authors' code is added if one is released.

**Splits.** Main: hold out one whole exploit (8 folds). Second: hold out one scenario (4 folds). No run is in both training and test.

**Threshold.** Set on attack-free telemetry of the training runs, at one false alarm per hour.

**Metrics.** Attacks detected out of 64 with a 95% interval, false alarms per hour on test runs, delay, precision at an assumed one attack per day, AUROC with a bootstrap over runs. Paired comparisons use runs as the unit, with Holm's correction.

**Controls.** (a) Null: the label is moved to an attack-free moment of the same run. (b) Position: windows at minute 15 of the runs without attack must not score higher than others. (c) Timing probe: time since start only; expected to look perfect, which shows why random window splits mislead. (d) File edge. (e) Load probe: client log only. (f) Duplicates between archives.

**Perturbations (simulated).** Client clock and node clocks shifted by 5, 15 and 60 s; client log missing; one node missing; random loss of 50% and 90% of system calls.

**Reporting.** Every item above is reported whatever it shows. Later additions are marked as such. Trace and pod results on injected faults remain a separate case study and support no intrusion claim. Not covered: floods, password guessing, exfiltration, other applications.
