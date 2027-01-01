# Second dataset: details fixed after seeing the file structure, before any detection score (30 December 2026)

Recordings last about 45 s, not 36 minutes, and only the start of an exploit is given. Plan v1 therefore has to be adapted:

- Windows of 5 s from the start of a recording; the last one may be shorter. All windows are scored. A window is positive from the one that contains the first exploit time to the end of the recording (convention of the dataset). An attack is found if any positive window raises an alarm.
- No calibration inside a recording. Features are normalised with the attack-free training recordings of the same scenario (folder "training"), which a defender would have.
- One-line rule: alarm at a program start (execve, any direction) if the training recordings of the scenario contain none; otherwise silent. Unseen calls: number of call names absent from those training recordings; any is an alarm.
- Forest, logistic regression, isolation forest: one scenario held out. Fitted on the other four: attack windows, and attack-free windows of the folders validation and test. Threshold: at most one false alarm per hour on attack-free recordings of those four scenarios. One alarm per recording at most.
- False alarms on the held-out scenario: attack-free test recordings and the time before the exploit.
- Null label: the same number of windows (as many as exist) just before the exploit window.
- Loss of 50% and 90% of calls in the test scenario; program-start calls removed.
- Extra shortcut checks: exploit start (spread), length of recordings with and without attack, dates, and whether a forest can tell the time before an exploit from an attack-free recording (5-fold, by recording). The last should be near 0.5.
- Clock: first packet against first system call, and cross-correlation of packets and calls per second.
- STIDE cannot be run: the reduced files hold counts, not sequences. To be stated.
- Everything is reported per scenario as well.

Added after checks 1 and 2, before any detection score: 40 of the 120 attack recordings of CVE-2012-2122 last 17 to 84 minutes, so an alarm by chance is likely before their end. Next to the count "until the end of the recording" we report the count within 30 s of the exploit start. The null uses the windows before the exploit.
