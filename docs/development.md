# Development workflow

The public repo is the single source of truth. Private bits never enter it:

- `main/secrets.h` - gitignored, lives only on build machines and dev boxes
- deploy host details - your own infra, out of scope for the repo

Typical iteration loop:

```sh
# 1. clone on your build machine (needs esp-idf v5.4+ and a secrets.h)
git clone https://github.com/daubman/esp32-wifi-sniffer.git
cd esp32-wifi-sniffer
cp secrets.h.template main/secrets.h   # fill in real values once

# 2. edit, commit, push
# 3. on the build machine: git pull && tools/deploy.sh
#    deploy.sh refuses to build with template secrets, stamps the version,
#    builds esp32s3 + esp32c5 in docker (pinned toolchain, see docs/ota.md),
#    and publishes both per-architecture streams to the ota host
# 4. healthy devices self-update within one ~30s cycle
```

Branching: main is deployable. If you are experimenting with capture-path
changes that might break uplink, the rollback machinery is the safety net,
but prefer testing on one physically reachable board first.
