# Source of this directory

The seven JSON files here are the VAID interop vector pack, copied unmodified
from the VAID repository. That repository is the one source of truth for the
pack; this directory is a pinned copy.

- Repository: https://github.com/solara-associates/vaid
- Tag: `conformance-v4`
- Commit: `b4a0d0fccf07e724e09512667cc8483012ea99ea`
- Directory: `docs/conformance/v4`
- Licence: Apache License 2.0, theirs (see `NOTICE` at the root of this repository)

The pack's README, its table of expected results, its key notes, its change
log and its generator and verifier scripts stay in the VAID repository and are
not copied here.

## SHA-256

As listed in the pack's `MANIFEST.md` at that tag, and checked on every test
run by `TestInteropPackIsPinned` in `interop_test.go`.

```
652583cc5ea0741698390e4c56babcd72d29e397ba2f5eb22b3f45819e535bf7  valid_single_hop.json
1899161265d5e6a317a22363ad031046e617ba601663e51589e64d4ebeaba2f6  valid_one_hop_delegation.json
6f8058c18f7223aebe358c97d0178559b05656e1a95fe8f510e86909834a6e4d  scope_widened_on_delegation.json
9367647a706429e460f695983787ffb1083083141bf10b51622bbc7bab462d76  expired_badge.json
b02b38c7f358601d64d0dfecef99b8825a47872cc1864134e02fa80e8301fc6c  revoked_before_action.json
146a7cf7fd8a8ec1eb4ff59b51315e378ee20a28c602dea8c2bf836c69f7844c  incomplete_chain.json
433482b8039fb51dfacc12af0243afe04b8bdfdc57c2b812c6f3e9a2b7bde935  revocation-list.json
```

## If a vector looks wrong

Report it to the VAID repository. Do not edit the copy here: the test that
checks these hashes would fail, and it should.

## Keys

Every key in the pack is a published test key for the `vaid.example` trust
domain. None is, or should ever be, used for anything else.
