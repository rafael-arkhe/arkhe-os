Name:           arkhe-os
Version:        0.1.0
Release:        1%{?dist}
Summary:        Deterministic Verified Operating System

License:        AGPL-3.0-only
URL:            https://github.com/rafael-arkhe/arkhe-os
Source0:        %{name}-%{version}.tar.gz

BuildRequires:  rust cargo systemd-rpm-macros
Requires:       bcachefs-tools nftables systemd

%description
Arkhe OS is a deterministic, AI-first operating system with zero-trust execution
and cryptographically verifiable state ledger.

%prep
%autosetup

%build
cargo build --release --workspace --locked

%install
rm -rf %{buildroot}
install -dm755 %{buildroot}/usr/bin
install -dm755 %{buildroot}/usr/lib/systemd/system
install -dm755 %{buildroot}/etc/arkhe
install -dm755 %{buildroot}/var/lib/arkhe
install -dm755 %{buildroot}/usr/share/man/man1

for bin in arkhe arkhe-tui arkhe-mcp arkhe-os arkhe-verify arkhe-wormgraph; do
    install -Dm755 "target/release/${bin}" "%{buildroot}/usr/bin/${bin}"
done

for unit in packaging/arkhe-os/etc/systemd/system/*; do
    install -Dm644 "${unit}" "%{buildroot}/usr/lib/systemd/system/$(basename "${unit}")"
done

%files
/usr/bin/arkhe
/usr/bin/arkhe-tui
/usr/bin/arkhe-mcp
/usr/bin/arkhe-os
/usr/bin/arkhe-verify
/usr/bin/arkhe-wormgraph
/usr/lib/systemd/system/
/etc/arkhe/
/var/lib/arkhe/
/usr/share/man/man1/

%changelog
* Mon Jan 01 2025 Arkhe OS Core Team <dev@arkhe.os> - 0.1.0-1
- Initial RPM release
