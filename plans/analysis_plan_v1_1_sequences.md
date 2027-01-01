# Addition to plan v1: a published sequence detector (STIDE). Written 30 December 2026, before any of its scores were computed.

- Method: Forrest et al. 1996 / Hofmeyr et al. 1998 (STIDE). Own implementation; not the authors' code. Sequence length 6, entry events of system calls, one sequence stream per thread.
- Database: per service, all sequences in attack-free windows of the training runs. Attack labels are used only to leave out the attack windows and the 60 s after them.
- Score of a container in a 5 s window: number of different sequences that are not in the database of its service. Run score: maximum over containers. (The original counts mismatches in a fixed-length frame; we count different sequences per window. This is a deviation and will be stated.)
- Threshold: the training runs are divided in two halves by repeat number (repeat 1 builds the database, repeat 2 sets the threshold at one false alarm per hour, as for the other detectors). A second version uses all training runs for the database and any mismatch as alarm.
- Splits, decision windows, metrics: as in plan v1 (unseen exploit is primary, unseen scenario secondary).
- Both versions are reported, whatever they show.

# Second addition: legitimate commands (added after seeing that the rule and the forest raise alarms at all eight administrative command sequences that the authors of the data ran in the long attack-free recording)

- Question: can a random forest learn to tell an exploit it has never seen from an administrator's commands, if it has seen some commands in training?
- For each held-out exploit, the forest is trained (a) as before without commands and (b) with the windows of four of the eight command sequences added as attack-free examples (sequences 1,3,5,7, then 2,4,6,8). Tested on the held-out exploit's eight runs and on the other four sequences. The client log is not used. Threshold as in plan v1, from the short training runs.
- Reported: attacks found, command sequences that raise an alarm. Exploratory, because the question arose from the data.

Added after the first run of this test: the eight sequences are of three kinds that repeat in turn (files opened: about 330, 201 and 87), so the split above lets the forest see every kind. A harder split holds out one whole kind (sequences 1,4,7 / 2,5,8 / 3,6) and trains on the other two.

Control for the recording (written before its scores): attacks and commands come from different recordings (November and June 2023). The forest could separate the recordings instead of the actions. We therefore exchange the backgrounds (simulated): the calls that an attack window adds over the median of the 12 windows before it are placed on quiet windows of the long recording, and the calls that a command window adds are placed on quiet windows of the attack runs. If the forest reads the action, the results stay the same. Models: those that hold out one kind of command and one exploit.

Result of this control so far: it fails. Commands on the background of the attack runs raise an alarm in all cases. The forest had learned the recording. Follow-up, written before its scores: train with exchanged backgrounds. The forest also gets (i) the training attacks placed on quiet windows of the first half of the long recording, (ii) the seen kinds of commands placed on quiet windows of the training runs, (iii) quiet windows of the first half of the long recording. Test, with one exploit and one kind of command held out: attacks and commands as recorded, attacks on quiet windows of the second half of the long recording, commands on the background of the held-out runs. A success needs all four. Exploratory.
