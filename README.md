# Blog Assets

Companion code, scripts, notebooks, and reproducible artifacts accompanying my technical blog posts.

Each post lives in its own self-contained folder under a topic directory with its own setup instructions, dependencies, and pinned upstream versions.

## Index

### [Kustology](kustology/) (KQL Static Analysis)

| Post | Link | Code |
|---|---|---|
| Part 1: Deep KQL Analysis with Kustology | [Medium](https://medium.com/detect-fyi/deep-kql-analysis-with-kustology-f07de9b02829) | *(examples in [k4otix/kustology](https://github.com/k4otix/kustology))* |
| Part 2: Why Valid KQL Fails in Production | [Medium](https://medium.com/detect-fyi/why-valid-kql-fails-in-production-b0035d277875) | [`kustology/part_2_ir_analyzers/`](kustology/part_2_ir_analyzers/) |

<!-- Add new topics as ### headings above -->

## Conventions

- **Self-contained posts:** Each post folder carries its own `README.md`, prerequisites, and pinned dataset/tool versions so older posts stay reproducible as new topics are added.
- **Pinned outputs included:** Key generated text outputs and figures are checked in under each post's `out/` folder so published numbers remain traceable even as upstream repos evolve.

---

*Unless noted otherwise in a subdirectory, code in this repository is provided for educational and reference purposes. Third-party product names and trademarks belong to their respective owners.*
