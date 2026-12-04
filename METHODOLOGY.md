# Reproducible Science Methodology & Roadmap

This repository is built around a simple premise: **before trusting any result—especially in AI-assisted research—you must make self-deception mechanically hard.**

## Core Principles

1. **Separated Roles:** Design/review, implementation, and blind contrast should not share unexamined assumptions.
2. **Synthetic-First Validation:** Every detector or metric is tested on synthetic positive/negative controls before touching real data.
3. **Strict Temporal & Holdout Discipline:** Exploration data and sealed holdout data never mix; future leakage is blocked by construction.
4. **Honest Kill Gates:** Discarding a hypothesis that fails falsification is a recorded scientific success, not a failure.

## Planned Modules

- **v0.1 — Deterministic Sealing, Static Verification & Trusted QA (`horizm`, current):** Experiment bundle integrity checks with zero runtime dependencies; external digest required for independent identity verification.
- **v0.2 — Zero-Lookahead Causal Time-Series Core:** Strict temporal boundary enforcement, conservative gap/ambiguity semantics, exact session calendars, and `fractions.Fraction` exact quantiles.
- **v0.3 — Scientific Falsification Harness:** Built-in negative controls (drift, random walk, mirror signal), deterministic `PCG64` block bootstrap, leave-one-block-out sensitivity, and binary kill gates.
