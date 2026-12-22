#!/bin/bash
# Build the release binary and assemble a .deb. Runs inside the builder
# container; see ../build.sh for the host side.
set -euo pipefail

: "${SRC_DIR:=/src}"
: "${OUT_DIR:=/out}"
: "${DIST_TAG:?DIST_TAG must be set (e.g. deb13, ubuntu24.04)}"
: "${DEB_REVISION:=1}"
: "${MAINTAINER:=natstream maintainers <root@localhost>}"

PKG=natstream
BIN=natstream

version=$(awk -F'"' '/^version[[:space:]]*=/ {print $2; exit}' "${SRC_DIR}/Cargo.toml")
[ -n "${version}" ] || { echo "could not read version from Cargo.toml" >&2; exit 1; }

arch=$(dpkg --print-architecture)
# A SemVer prerelease sorts below its final release. Only Debian's tilde
# has that ordering. Hyphens in build metadata are unrelated.
upstream_version="${version}"
if [[ "${version%%+*}" == *-* ]]; then
    upstream_version="${version/-/\~}"
fi
deb_version="${upstream_version}-${DEB_REVISION}~${DIST_TAG}"

echo "==> ${PKG} ${deb_version} (${arch})"
echo "    $(rustc --version)"
# shellcheck source=/dev/null
. /etc/os-release
echo "    ${PRETTY_NAME}"

# The source is mounted read-only, so the build tree lives in the cache mount.
cd "${SRC_DIR}"
cargo build --release --locked

binary="${CARGO_TARGET_DIR:-${SRC_DIR}/target}/release/${BIN}"
[ -x "${binary}" ] || { echo "missing build output: ${binary}" >&2; exit 1; }

stage=$(mktemp -d)
depdir=$(mktemp -d)
trap 'rm -rf "${stage}" "${depdir}"' EXIT

install -D -m 0755 "${binary}"                              "${stage}/usr/sbin/${BIN}"
strip --strip-unneeded "${stage}/usr/sbin/${BIN}"

install -D -m 0644 "packaging/systemd/${PKG}.service"       "${stage}/usr/lib/systemd/system/${PKG}.service"
install -D -m 0644 "packaging/default/${PKG}"               "${stage}/etc/default/${PKG}"
install -D -m 0644 README.md                                "${stage}/usr/share/doc/${PKG}/README.md"
install -d -m 0755 "${stage}/usr/share/man" "${stage}/usr/share/man/man8"
gzip -9n < "packaging/${PKG}.8" > "${stage}/usr/share/man/man8/${PKG}.8.gz"
chmod 0644 "${stage}/usr/share/man/man8/${PKG}.8.gz"

# The package version varies by distribution and Debian revision. Generate
# the corresponding entry from the same metadata as the control file.
changelog_date=$(LC_ALL=C date -Ru --date="@${SOURCE_DATE_EPOCH:-$(date +%s)}")
cat > "${depdir}/changelog" <<EOF
${PKG} (${deb_version}) ${VERSION_CODENAME}; urgency=medium

  * Package NatStream ${version} for ${DIST_TAG} with its systemd service
    and editable collector configuration.

 -- ${MAINTAINER}  ${changelog_date}
EOF
gzip -9n < "${depdir}/changelog" > "${stage}/usr/share/doc/${PKG}/changelog.Debian.gz"
chmod 0644 "${stage}/usr/share/doc/${PKG}/changelog.Debian.gz"

# The licence in full, and the copyright notice naming its holder.
install -D -m 0644 LICENSE                                  "${stage}/usr/share/doc/${PKG}/LICENSE"
install -D -m 0644 NOTICE                                   "${stage}/usr/share/doc/${PKG}/NOTICE"

# Debian expects a machine-readable copyright file at this exact path. It may
# point at the common-licenses copy rather than repeating the text, which
# base-files ships on every Debian and Ubuntu system.
cat > "${stage}/usr/share/doc/${PKG}/copyright" <<'COPYRIGHT'
Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/
Upstream-Name: NatStream
Source: https://github.com/FastNetMon/NatStream

Files: *
Copyright: 2026 FastNetMon LTD
License: Apache-2.0
 Licensed under the Apache License, Version 2.0 (the "License");
 you may not use this file except in compliance with the License.
 You may obtain a copy of the License at
 .
     http://www.apache.org/licenses/LICENSE-2.0
 .
 Unless required by applicable law or agreed to in writing, software
 distributed under the License is distributed on an "AS IS" BASIS,
 WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 See the License for the specific language governing permissions and
 limitations under the License.
 .
 On Debian systems the complete text of the Apache License 2.0 can be found
 in /usr/share/common-licenses/Apache-2.0, and a copy is installed alongside
 this file as LICENSE.
COPYRIGHT
chmod 0644 "${stage}/usr/share/doc/${PKG}/copyright"

install -d -m 0755 "${stage}/DEBIAN"
for script in postinst prerm postrm; do
    install -m 0755 "packaging/deb/${script}" "${stage}/DEBIAN/${script}"
done

# Files under /etc that dpkg must not clobber on upgrade.
printf '/etc/default/%s\n' "${PKG}" > "${stage}/DEBIAN/conffiles"

# Derive the real libc dependency from the binary rather than guessing, since
# the whole point of building per distro is the glibc version.
mkdir -p "${depdir}/debian"
cat > "${depdir}/debian/control" <<EOF
Source: ${PKG}

Package: ${PKG}
Architecture: ${arch}
EOF
depends=$(cd "${depdir}" && dpkg-shlibdeps -O --ignore-missing-info \
            "${stage}/usr/sbin/${BIN}" 2>/dev/null | sed -n 's/^shlibs:Depends=//p')
if [ -z "${depends}" ]; then
    echo "    warning: dpkg-shlibdeps produced nothing, falling back to libc6" >&2
    depends="libc6"
fi
echo "    Depends: ${depends}"

installed_size=$(du -ks "${stage}" | cut -f1)

cat > "${stage}/DEBIAN/control" <<EOF
Package: ${PKG}
Version: ${deb_version}
Section: net
Priority: optional
Architecture: ${arch}
Depends: ${depends}
Installed-Size: ${installed_size}
Maintainer: ${MAINTAINER}
Description: conntrack NAT event IPFIX / NetFlow v9 exporter
 Exports Linux conntrack NAT events as IPFIX (RFC 7011) or NetFlow v9
 (RFC 3954) flow records over UDP.
 .
 It subscribes to conntrack netlink notifications, filters them to IPv4 NAT
 sessions, and sends a record per session create and delete to a collector,
 carrying both the original and the translated address and port.
 .
 The packaged service runs unprivileged under a transient systemd user with
 CAP_NET_ADMIN, and must be pointed at a collector in
 /etc/default/${PKG} before it will start.
EOF

mkdir -p "${OUT_DIR}"
deb="${OUT_DIR}/${PKG}_${deb_version}_${arch}.deb"
dpkg-deb --root-owner-group --build "${stage}" "${deb}" >/dev/null

# A package that does not unpack cleanly is worse than no package.
dpkg-deb --info "${deb}" >/dev/null
echo "==> ${deb}"
dpkg-deb --contents "${deb}" | awk '{printf "    %s %s %s\n", $1, $3, $6}'
