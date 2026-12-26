Name:           arkhe-os
Version:        0.1.0
Release:        2%{?dist}
Summary:        Sistema operacional determinístico e verificável (CLI, TUI, daemons e MCP Server)

License:        AGPL-3.0-only
URL:            https://github.com/rafael-arkhe/arkhe-os
Source0:        %{name}-%{version}.tar.gz

BuildRequires:  rust cargo systemd-rpm-macros
Requires:       bcachefs-tools nftables systemd

%description
O Arkhe OS é um sistema operacional determinístico e verificável voltado a IA,
com execução zero-trust, CLI, TUI, daemons, servidor MCP e ledger de estado
criptograficamente verificável.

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
/usr/lib/systemd/system/arkhe-*
%dir /etc/arkhe
%dir /var/lib/arkhe

%changelog
* Fri Dec 25 2026 Arkhe OS Core Team <dev@arkhe.os> - 0.1.0-2
- Alinha licença AGPL-3.0-only, URL canônica, build --locked, instalação fail-closed de binários e unidades systemd
* Mon Jan 01 2025 Arkhe OS Core Team <dev@arkhe.os> - 0.1.0-1
- Initial RPM release
