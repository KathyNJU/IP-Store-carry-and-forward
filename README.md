# IPSNet Prototype

This project implements an experimental SRv6 store-carry-and-forward prototype.

The prototype combines Linux kernel extensions, modified iproute2 utilities, a userspace ContactManager, and modified picoquic endpoints. Experiments use five network namespaces connected by virtual Ethernet links within one Linux virtual machine.

## Components and release layout

The following is the intended release layout.

| Path | Contents |
|---|---|
| `linux_modified/` | IPSNet Linux-kernel modifications based on Linux 5.4 |
| `iproute2_modified/` | IPSNet iproute2 modifications based on iproute2 6.8.0 |
| `contactmanager/` | ContactManager source files |
| `picoquic-master/` | Modified picoquic source with endpoint-profile support |
| `experiments/` | Python experiment scripts and experiment instructions |
| `docs/` | Build and implementation documentation |
| `LICENSE.md` | Component-level licensing information |
| `COPYING` | GNU GPL version 2 license text |

## Getting started

1. Follow [Build and installation](docs/BUILD_AND_INSTALL.md).
2. Read [Implementation](docs/IMPLEMENTATION.md) for protocol behavior and scope.
3. Follow [Experiments](experiments/README.md).

## Scope

The evaluated implementation provides SRv6-assisted store-carry-and-forward mechanism, persistent packet storage, preconfigured contact scheduling, and static QUIC endpoint profiles.

The prototype uses software link emulation. It does not establish operation over physical space links, orbital contact prediction, dynamic routing optimization, QoS guarantees, IPsec protection, or the architectural intelligence framework. ARM execution has not been validated.

## Related publication

An earlier conference paper reports part of the work underlying this prototype: [“SRv6 Based Store-Carry-and-Forward Networking for Deep Space”](https://ieeexplore.ieee.org/abstract/document/10985507) (FCN 2024).

## License

This repository contains components under multiple licenses. Licensing applies on a per-component and per-file basis.

See [LICENSE.md](LICENSE.md) and the license notices in the individual source files for details.
