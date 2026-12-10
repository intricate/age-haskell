# age-haskell

Haskell implementation of
[age (**A**ctually **G**ood **E**ncryption)](https://age-encryption.org/v1).

## What is age?

age is a modern file encryption format with multiple pluggable recipients, and
seekable streaming encryption.

## Benchmarks

```
cabal bench age
```

To compare against an earlier run, save a baseline and then check the next run
against it:

```
cabal bench age --benchmark-options '--csv baseline.csv'
cabal bench age --benchmark-options '--baseline baseline.csv --fail-if-slower 15'
```

`--fail-if-slower 15` fails any benchmark that is more than 15% slower than the
baseline. Use `-p` to run a subset, e.g. `--benchmark-options '-p /decrypt/'`.
