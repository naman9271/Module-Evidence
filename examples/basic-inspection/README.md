# Basic inspection

Collects evidence for one public module, writes a full bundle and replays it. Needs the network for the first step.

```sh
sh run.sh
sh run.sh github.com/BurntSushi/toml@v1.4.0
```

`--strict` makes the first step fail if the hashes can't be confirmed by the checksum log.

The bundle has the module zip inside. Before you pass it on, check that the licence of the module allows it.
