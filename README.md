# Audit protocol for recordings used to test intrusion detection

Code, plans and scores for the paper "What Intrusion Detectors Really Learn: An Audit Protocol for Attack Recordings". The package contains counts and scores, not the original recordings.

## Contents
- `plans/`: analysis plans, with the time at which each was fixed and what was added later.
- `flora/`: first data set, Microservice Intrusion Detection Dataset, doi 10.5281/zenodo.10655126 (CC BY 4.0). `win/` counts per second for 72 runs, `seq/` call sequences, `scores/` saved scores, `admin*.log` tests with operator commands.
- `lidds/`: second data set, LID-DS 2021, five scenarios. `all.pkl.gz` counts per window.

## Where each step of the protocol is
| Step | First data set (`flora/code`) | Second data set (`lidds/code`) |
|---|---|---|
| 1 Position | `controls.py` | `check.py` |
| 2 Target, date, length | `controls.py` | `check.py`, `evalid2.py` |
| 3 Simple baselines | `evalids.py`, `stide.py`, `metrics.py` | `evalid2.py` |
| 4 Moved label | `metrics.py` | `evalid2.py` |
| 5 Removed evidence | `evalids.py exploit 0/1 drop_exec` | `evalid2.py drop` |
| 6 Legitimate actions | `falsealarms.py`, `admin.py`, `admin_type.py` | none available |
| 7 Exchanged backgrounds | `admin_swap.py`, `admin_mix.py` | not run |
| 8 Clocks | `lag.py`, `papertab.py` | `check.py` |

Table 1 of the paper summarises these outputs.

## Reproduce the tables (minutes)
    pip install -r requirements.txt
    python flora/code/controls.py                  # attack times, targets, dates
    python flora/code/metrics.py exploit           # also: scenario_clean, exploitdrop_exec, stideexploit, stidescenario
    python flora/code/papertab.py                  # Tables 2 and 4 and Figure 2 (fig_clock.pdf), written to flora/paper
    python flora/code/swaptab.py                   # Table 3
    python lidds/code/table.py                     # Table 5, upper part
    python lidds/code/check.py                     # Table 5, lengths; timing and clocks
    python flora/code/calib.py lidds flora/paper    # Figures 3 and 4; the source of Figure 1 is flora/paper/Figure_1.tex

## Recompute the scores
- `python flora/code/evalids.py exploit 0/1` (split, shard; add `_clean` or `drop_exec`), `python flora/code/stide.py`, `python lidds/code/evalid2.py [drop]`.
- Ablation: `python flora/code/ablation.py 0/2 > flora/abl0.log`, the same with `1/2` and `abl1.log`, and `python lidds/code/ablation2.py > lidds/abl.log`.
- The long recording is not included because of its size. `stream_train.py` reads it from Zenodo (15.8 GB), `agglong.py node1` and `agglong.py node2` reduce it, then `falsealarms.py`, `admin.py`, `admin_type.py`, `admin_swap.py` and `admin_mix.py` run on it.
- `ngram.c` must be compiled first for `seq.py`: `gcc -O2 -o flora/ngram flora/code/ngram.c`.
- LID-DS: `lidds_prepare_colab.ipynb` reduces the original files, `load.py` builds `all.pkl.gz`.

## Notes
- STIDE is our own implementation. It counts different unseen sequences per window.
- Damaged telemetry and exchanged backgrounds are simulated. Everything else is computed on the recordings as published.
- The `.pkl` and `.pkl.gz` files are Python pickles. Load them only from a source that you trust.
