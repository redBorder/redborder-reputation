%define debug_package %{nil}
%{!?__version: %define __version 1.0.0}
%{!?__release: %define __release 1}

Name:           redborder-reputation
Version:        %{__version}
Release:        %{__release}%{?dist}
Summary:        redborder reputation service for hashes, ips and urls
Group:          Applications/System
License:        AGPL-3.0
URL:            https://github.com/redBorder/redborder-reputation
Source0:        %{name}-%{version}.tar.gz

BuildRequires:  golang >= 1.26
BuildRequires:  make
BuildRequires:  systemd

Requires:       systemd

%description
redborder-reputation answers the reputation (score) of hashes, ips and urls
from the aerospike score sets and the online reputation providers, and gives
the lists that the sensors copy. It replaces the Java rb-reputation and keeps
its API (/reputation/v1/malware).

%prep
%setup -q

%build
make build VERSION=%{version}

%install
rm -rf %{buildroot}
install -D -m 0755 bin/%{name} %{buildroot}%{_bindir}/%{name}
install -D -m 0640 configs/config.yml %{buildroot}%{_sysconfdir}/%{name}/config.yml
install -D -m 0640 configs/weights.yml %{buildroot}%{_sysconfdir}/%{name}/weights.yml
install -D -m 0644 resources/systemd/%{name}.service %{buildroot}%{_unitdir}/%{name}.service

%pre
getent group %{name} >/dev/null || groupadd -r %{name}
getent passwd %{name} >/dev/null || \
    useradd -r -g %{name} -d / -s /sbin/nologin -c "User of %{name}" %{name}
exit 0

%post
%systemd_post %{name}.service

%preun
%systemd_preun %{name}.service

%postun
%systemd_postun_with_restart %{name}.service

%files
%{_bindir}/%{name}
%dir %attr(0750, root, %{name}) %{_sysconfdir}/%{name}
# chef renders them: an upgrade must not replace them
%config(noreplace) %attr(0640, root, %{name}) %{_sysconfdir}/%{name}/config.yml
%config(noreplace) %attr(0640, root, %{name}) %{_sysconfdir}/%{name}/weights.yml
%{_unitdir}/%{name}.service

%changelog
* Fri Dec 25 2026 manegron <manegron@redborder.com> - 1.0.0-1
- First version: Go rewrite of rb-reputation with the same API
