# Offline audit

Checks the sample bundles of this repository. No network needed.

```sh
sh run.sh
```

1. A full bundle is compared with a digest that was received separately, and the analysis is repeated.
2. A minimal bundle is checked. It only reaches level L0, because the files behind the claims are missing.
3. A damaged bundle is refused with exit code 4.

`config.yaml` next to the samples has the key of the test checksum log. You don't need a file like this for real modules.
