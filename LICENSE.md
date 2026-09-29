# Licensing

This repository contains IPSNet-original software together with modified third-party software. Licensing applies on a per-component and per-file basis.

## IPSNet-original software

The following IPSNet-original components are licensed under the GNU General Public License version 2 only (`GPL-2.0-only`):

- `contactmanager/`
- IPSNet experiment scripts under `experiments/`

The corresponding source files contain the SPDX identifier:

```text
SPDX-License-Identifier: GPL-2.0-only
```

A copy of the license is provided in the top-level `COPYING` file.

## Linux kernel modifications

Files under `linux_modified/` contain modifications to or extensions of the Linux kernel.

These files retain the license terms and SPDX license identifiers stated in the individual source files. Depending on the file, these may include `GPL-2.0-only`, `GPL-2.0-or-later`, or GPL-2.0 together with the Linux syscall exception.

The licensing terms stated in each individual file take precedence.

## iproute2 modifications

Files under `iproute2_modified/` contain modifications to or extensions of iproute2.

These files retain the applicable upstream license terms and the SPDX license identifiers or license notices stated in the individual source files.

The licensing terms stated in each individual file take precedence.

## picoquic

The modified picoquic source under `picoquic-master/` retains the upstream MIT License.

See `picoquic-master/LICENSE` for the applicable license terms.

## Other third-party software

Other third-party source code, libraries, tools, and dependencies retain their respective upstream licenses.

Nothing in this repository changes or replaces the license terms of third-party software.

## License precedence

Where a source file contains an SPDX license identifier or an explicit license notice, that identifier or notice governs the licensing of that file.
