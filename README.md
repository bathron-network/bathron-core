> **Historical repository — superseded by N; not maintained; see https://github.com/bathron-network/n-spec**

# Historical README

# BATHRON Core

This repository contains the historical DMM node, RPC client and build files.
The DMM public testnet was shut down on 5 October 2026; see
[network availability](https://github.com/bathron-network/n-spec/blob/main/STATUS.md#network-availability-and-commitments).
This repository is not maintained and does not implement N.

Current specifications, evidence and project status are maintained in
[n-spec](https://github.com/bathron-network/n-spec) and its
[STATUS.md](https://github.com/bathron-network/n-spec/blob/main/STATUS.md).

[Website](https://bathron.org) · [Overview](https://bathron.org/docs/overview.html) ·
[Trust model](https://bathron.org/docs/trust.html) · [Producers](https://bathron.org/docs/producers.html) ·
[Covenants and timelocks](https://bathron.org/docs/covenants.html) ·
[Settlement](https://bathron.org/docs/settlement.html)

## Consensus engine

Consensus engine **N** is specified in [bathron-network/n-spec](https://github.com/bathron-network/n-spec)
(v0.7, architecture frozen candidate, not mainnet-qualified).
This repository contains the historical DMM consensus, tagged `legacy-dmm-final`.
It is not an N implementation.

## Provenance

BATHRON is derived from [PIVX](https://github.com/PIVX-Project/PIVX).
See [COPYING](COPYING) for the copyright and licence notices.
This public tree is a controlled export; it is not the complete development history.
See [How this project is built](https://bathron.org/docs/how-this-project-is-built.html).

## Build and run

These historical instructions build DMM software. They do not produce an N node
or provide a way to join a running DMM network.

### Build

On Debian/Ubuntu:

```bash
sudo apt-get install -y build-essential libtool autotools-dev automake pkg-config \
    libssl-dev libevent-dev bsdmainutils python3 libboost-all-dev libsodium-dev libzmq3-dev
./autogen.sh
./configure --without-gui --disable-tests --disable-bench
make -j$(nproc)
```

This produces `src/bathrond` (daemon) and `src/bathron-cli` (RPC client). Published [releases](https://github.com/bathron-network/bathron-core/releases) belong to the legacy DMM network.

## Security

This historical code receives no fixes, including security fixes, and reports
concerning the former DMM consensus are no longer accepted.
For N, use the [n-spec security policy](https://github.com/bathron-network/n-spec/blob/main/SECURITY.md).
See [SECURITY.md](SECURITY.md) for this repository's scope.
