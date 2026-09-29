# Build and Installation

This guide builds the IPSNet kernel extensions, routing utilities, ContactManager, and QUIC implementation.

## Reference environment

The prototype is evaluated in a VMware virtual machine with the following configuration.

| Component | Version or configuration |
|---|---|
| Operating system | Ubuntu 18.04.6 LTS, x86_64 |
| Linux | 5.4 with IPSNet extensions |
| GCC | 7.5.0 |
| Python | 3.6.9 |
| CMake | 3.28.6 |
| OpenSSL | 1.1.1 |
| iproute2 | Modified 6.8.0 |
| ContactManager | Project C implementation |
| picoquic | Modified 1.1.53.0 |
| picotls | Commit `bfa67875982afc4c24f21e146cef4747fa189c2f` |

## Prerequisites

Download the complete modified **picoquic** and **ContactManager** source archives from the [GitHub repository](https://github.com/KathyNJU/IP-Store-carry-and-forward) and extract them into the workspace. These archives already include the project modifications and require no additional source-file replacement.

For **Linux 5.4** and **iproute2 6.8.0**, first obtain and extract the original sources of the specified versions. Then copy the files provided under `linux_modified/` and `iproute2_modified/` to the corresponding locations in each source tree, following the destination paths specified there. Overwrite the designated existing files and add any new files, preserving their directory structure. Complete these replacements before building either component.

Arrange the component sources according to the [repository layout](../README.md#components-and-release-layout). Set `IPSNET_ROOT` to the directory containing them:

```bash
export IPSNET_ROOT="$HOME/ipsnetdemo"
export KBUILD="$IPSNET_ROOT/build-linux-5.4-ipsnet"
```

Install dependencies:

```bash
sudo apt-get update
sudo apt-get install build-essential binutils git pkg-config bc flex bison libssl-dev libelf-dev libncurses5-dev libmnl-dev libcap-dev libselinux1-dev python3 tcpdump ethtool
```
Install CMake 3.28.6 from its [official release](https://github.com/Kitware/CMake/releases/tag/v3.28.6) if it is not already available. The initial picoquic configuration requires network access to fetch picotls.

Check the toolchain before building:

```bash
gcc -dumpfullversion
cmake --version | head -n 1
python3 --version
openssl version
```
The versions should match the reference table. Complete installation and reboot before running experiments.

## 1. Linux kernel

### Build and install

For the first build, initialize the build directory with the tested configuration:

```bash
mkdir -p "$KBUILD"
cp -v "/boot/config-$(uname -r)" "$KBUILD/.config"

bash "$IPSNET_ROOT/linux-5.4/scripts/config" --file "$KBUILD/.config" --disable ASHMEM --disable ANDROID_BINDER_IPC --disable ANDROID_BINDERFS --set-str SYSTEM_TRUSTED_KEYS "" --set-str LOCALVERSION "-ipsnet" --disable LOCALVERSION_AUTO

make -C "$IPSNET_ROOT/linux-5.4" O="$KBUILD" olddefconfig
make -C "$IPSNET_ROOT/linux-5.4" O="$KBUILD" prepare
make -C "$IPSNET_ROOT/linux-5.4" O="$KBUILD" -j2
sudo make -C "$IPSNET_ROOT/linux-5.4" O="$KBUILD" modules_install
sudo make -C "$IPSNET_ROOT/linux-5.4" O="$KBUILD" install
sudo update-grub
```

For subsequent builds, retain the existing `.config` and omit the copy step. The configuration sets `CONFIG_LOCALVERSION="-ipsnet"`. Rebuilding does not require a new kernel name.

Reboot and select `5.4.0-ipsnet` in GRUB.

### Verify

```bash
uname -r
```

**Expected:** `uname` reports `5.4.0-ipsnet`.

## 2. iproute2

### Build and install

```bash
cd "$IPSNET_ROOT/iproute2-6.8.0"
make -j2 PREFIX=/usr/local SBINDIR=/usr/local/sbin
sudo make install PREFIX=/usr/local SBINDIR=/usr/local/sbin
```

### Verify

```bash
/usr/local/sbin/ip -V
/usr/local/sbin/tc -V
cmp ./ip/ip /usr/local/sbin/ip
cmp ./tc/tc /usr/local/sbin/tc
```

**Expected:** The version commands print:

```text
ip utility, iproute2-6.8.0
tc utility, iproute2-6.8.0
```

Both file comparisons succeed.

These checks confirm that the routing utility recognizes End.XS and the running kernel exposes the IPSNet interface. Always use `/usr/local/sbin/ip` and `/usr/local/sbin/tc` when configuring the demonstration.

## 3. ContactManager

### Build and install

```bash
cd "$IPSNET_ROOT/contactmanager"
make KERNEL_SRC="$IPSNET_ROOT/linux-5.4"
sudo make KERNEL_SRC="$IPSNET_ROOT/linux-5.4" install
```

### Verify

```bash
/usr/local/sbin/contactmanager --help
```

**Expected:** Help lists `--store-dir`, `--contact-plan`, `--local-address`, `--epoch-monotonic-ns`, and `--confirmation-timeout-ms`.

ContactManager needs a local contact plan, an IPv6 address, and a store directory to operate.

## 4. picoquic

### Build and install

```bash
cmake -S "$IPSNET_ROOT/picoquic-master" \
  -B "$IPSNET_ROOT/build-picoquic" \
  -G "Unix Makefiles" \
  -DCMAKE_BUILD_TYPE=RelWithDebInfo \
  -DCMAKE_INSTALL_PREFIX=/usr/local \
  -DBUILD_SHARED_LIBS=OFF \
  -DPICOQUIC_FETCH_PTLS=ON \
  -DPICOQUIC_FETCH_PTLS_TAG=bfa67875982afc4c24f21e146cef4747fa189c2f \
  -DWITH_OPENSSL=ON \
  -DWITH_MBEDTLS=OFF \
  -DWITH_AEGIS=OFF \
  -DPICOQUIC_FETCH_AEGIS=OFF \
  -DWITH_FUSION=OFF \
  -DPTLS_WITH_FUSION=OFF \
  -DWITH_IO_URING=OFF \
  -DBUILD_PICO_SIM=OFF

cd "$IPSNET_ROOT/build-picoquic"
make -j2 && sudo make install
```

### Verify

```bash
grep '^#define PICOQUIC_VERSION' \
  "$IPSNET_ROOT/picoquic-master/picoquic/picoquic.h"
git -C "$IPSNET_ROOT/build-picoquic/_deps/picotls-src" rev-parse HEAD
cmp ./picoquicdemo /usr/local/bin/picoquicdemo

pico_help=$(/usr/local/bin/picoquicdemo -h 2>&1) || test "$?" -eq 1
printf '%s\n' "$pico_help" | grep -F -- '-g'

openssl verify \
  -CAfile "$IPSNET_ROOT/picoquic-master/certs/test-ca.crt" \
  "$IPSNET_ROOT/picoquic-master/certs/cert.pem"
test -r "$IPSNET_ROOT/picoquic-master/certs/key.pem"
```

**Expected:** The version contains `1.1.53.0`, the picotls commit matches the pinned revision, and `cmp` succeeds. Help describes the `-g` transport-profile option. Certificate verification ends in `cert.pem: OK`, and the test key is readable.
