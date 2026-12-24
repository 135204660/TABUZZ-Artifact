# TABUZZ Artifact

Artifact for the paper **"TABUZZ: A Novel Mutation Strategy Driven by Tabu Search with Byte Analysis for Greybox Fuzzing"** (TDSC major revision, manuscript ID TDSC-2025-07-1028).

## Contents

| Path | Description |
|:---|:---|
| `TABUZZ_prototype.zip` | TABUZZ prototype implemented on AFL 2.57b. Contains `Tabuzz` (full version), `Tabuzz-BA` (byte-analysis module only) and `Tabuzz-TS` (tabu-search mutation module only, used for the ablation study). |
| `seed_corpus.zip` | Initial seed corpus used in the comparison experiments. |
| `aflpp_port/tabuzz_mutator.c` | AFL++ port of the TABUZZ mutation component, implemented as an AFL++ Custom Mutator. |

## Build and run the AFL 2.57b prototype

```bash
unzip TABUZZ_prototype.zip
cd Tabuzz
make
./afl-fuzz -i <seeds> -o <out_dir> -d -- <target> @@
```

`Tabuzz-BA` and `Tabuzz-TS` follow the same usage.

## Build and run the AFL++ port

```bash
cd aflpp_port
gcc -shared -fPIC -I <AFLplusplus>/include -o tabuzz_mutator.so tabuzz_mutator.c

export AFL_CUSTOM_MUTATOR_ONLY=1
export AFL_CUSTOM_MUTATOR_LIBRARY=$PWD/tabuzz_mutator.so
<AFLplusplus>/afl-fuzz -i <seeds> -o <out_dir> -- <target> @@
```

## Uploading the seed corpus via the GitHub web UI

The GitHub web interface limits a single uploaded file to 25 MB. If you use the web UI, upload `seed_corpus_split/seed_corpus.zip.001` and `.002` and concatenate them (see `seed_corpus_split/说明_如何合并.txt`). With git command line or GitHub Desktop, upload `seed_corpus.zip` (31.8 MB) directly.

## Notes

- The prototype is built on AFL 2.57b, and all the main experiments reported in the paper were conducted with this implementation.
- The AFL++ port implements the mutation component of TABUZZ through the AFL++ Custom Mutator API and was validated with a one-hour run on `readelf`.
- The seed corpus is provided for reproducibility. All fuzzers compared in the paper were run on the same targets with the same initial seed corpus.
