# Project Wycheproof test vectors

The `*.json.gz` files are unmodified test vectors from
[Project Wycheproof](https://github.com/C2SP/wycheproof), directory `testvectors_v1`, at commit
`cb2308fa39a7451e03405ef4796d62dc9924d82d`, compressed with `gzip -9 -n`.

They are licensed under the Apache License 2.0 (see `LICENSE` in this directory), unlike the
rest of gmrtd. They are only read by the tests of the `primecurve` package and are not part of
any build.
