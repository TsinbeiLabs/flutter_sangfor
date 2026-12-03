## 0.0.15

* Depend on flutter_sangfor 0.0.15 for OHOS VPN authorization before connection.

## 0.0.14

* Depend on flutter_sangfor 0.0.14, which renames an already-saved iOS VPN
  configuration in place so upgrades pick up the localized entry name.

## 0.0.13

* Depend on flutter_sangfor 0.0.13, which stops leaking the package name into
  the iOS VPN configuration and the Android VPN session name.

## 0.0.12

* Depend on flutter_sangfor 0.0.12, which reports Android VPN revocations.

## 0.0.11

* Depend on flutter_sangfor 0.0.11 with the iOS build compatibility fixes.

## 0.0.10

* Lockstep release with `flutter_sangfor` 0.0.10.
## 0.0.9

* Lockstep release with `flutter_sangfor` 0.0.9.
## 0.0.8

* Lockstep release with `flutter_sangfor` 0.0.8.

## 0.0.7

* Lockstep release with `flutter_sangfor` 0.0.7.
## 0.0.7

* Lockstep release with `flutter_sangfor` 0.0.7.
## 0.0.6

* Lockstep release with `flutter_sangfor` 0.0.6.
## 0.0.5

* Lockstep release with `flutter_sangfor` 0.0.5.

## 0.0.4

* Lockstep release with `flutter_sangfor` 0.0.4.

## 0.0.3

* Lockstep release with `flutter_sangfor` 0.0.3.
## 0.0.2

* Bump the pointycastle dependency to ^4.0.0.
* Add an example covering the connector and `dialTcp`.

## 0.0.1

* Add the EasyConnect connector: login, conf parsing, a minimal TLS 1.1/1.2
  client, token exchange, RX/TX streams, and heartbeat keep-alive.
* Add TCP-over-L3 synthesis: IPv4/TCP/UDP packet building and parsing,
  DNS query/parse over the tunnel, and a retransmitting client TCP state
  machine with out-of-order reassembly and zero-window probing.
* Add `dialTcp` and a userspace TCP proxy over the L3 tunnel.
## 0.0.16

* Publish the lockstep package release with the updated Sangfor core dependency.
