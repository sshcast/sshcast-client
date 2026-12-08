%global debug_package %{nil}
%global rustflags_codegen_units 16

Name:           sshcast-client
Version:        0.2.0
Release:        1%{?dist}
Summary:        Workstation GUI and Enrollment CLI for Sshcast Roaming SSH Agent
License:        MIT OR Apache-2.0
URL:            https://github.com/sshcast/sshcast-client
Source0:        %{name}-%{version}.tar.gz

BuildRequires:  cargo
BuildRequires:  rust
BuildRequires:  gcc
BuildRequires:  systemd-rpm-macros
Requires:       systemd

%description
Sshcast Workstation Client (sshcast-client) maintains persistent outbound
bidirectional gRPC streams to sshcast-server coordinators, verifies relay
NodeGrants and end-to-end SignRequest signatures, pops a native egui approval
window (displaying verified hostname, target SSH user, and 6-level /proc
ancestry), and bridges approved requests to the local OS SSH agent.

%prep
%autosetup -n %{name}-%{version}

%build
export CARGO_BUILD_JOBS="${RPM_BUILD_NCPUS:-$(nproc)}"
if [ -d vendor ]; then
  cargo build %{?_smp_mflags} --release --offline --locked --bins
else
  cargo build %{?_smp_mflags} --release --locked --bins
fi

%check
export CARGO_BUILD_JOBS="${RPM_BUILD_NCPUS:-$(nproc)}"
if [ -d vendor ]; then
  cargo test %{?_smp_mflags} --release --offline --locked
else
  cargo test %{?_smp_mflags} --release --locked
fi

%install
install -D -m 0755 target/release/sshcast-client %{buildroot}%{_bindir}/sshcast-client
install -D -m 0644 systemd/sshcast-client.service %{buildroot}%{_userunitdir}/sshcast-client.service

%post
%systemd_user_post sshcast-client.service

%preun
%systemd_user_preun sshcast-client.service

%files
%license LICENSE-MIT LICENSE-APACHE
%doc README.md
%{_bindir}/sshcast-client
%{_userunitdir}/sshcast-client.service

%changelog
* Tue Dec 08 2026 Paul Komkoff <i@stingr.net> - 0.2.0-1
- Migrate workstation client, tray, pairing, recovery vault, and WASM engine to Protocol v2 hybrid ECDSA P-384 + ML-DSA-65 / ECDH P-384 + ML-KEM-768, default built-in SSH keys to ECDSA P-384, and enable post-quantum hybrid TLS (aws-lc-rs)

* Sun Nov 29 2026 Paul Komkoff <i@stingr.net> - 0.1.6-1
- Add WASM workstation state export/import, FFI buffer zeroization, and embedded RSA test fixture without runtime ssh-keygen dependency

* Sun Nov 29 2026 Paul Komkoff <i@stingr.net> - 0.1.5-1
- Add pure-Rust WASM-compatible crypto and full GitHub signup, device pairing, recovery vault, and bundle minting support in WASM engine

* Sat Nov 28 2026 Paul Komkoff <i@stingr.net> - 0.1.4-1
- Synchronize pairing approval prompt gate in integration tests to eliminate CI race

* Fri Nov 27 2026 Paul Komkoff <i@stingr.net> - 0.1.3-1
- Fix Windows unit test manifest embedding and resolve TaskDialogIndirect dynamically

* Fri Nov 27 2026 Paul Komkoff <i@stingr.net> - 0.1.1-1
- Add zero-trust device pairing, background pairing approval prompts, and recovery passphrase vault support

* Sun Nov 08 2026 Paul Komkoff <i@stingr.net> - 0.1.0-1
- Initial Fedora RPM package for sshcast-client
