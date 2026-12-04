# Modbus implementation boundaries — standard, vendor capability and evidence policy

- Review date: 2026-11-09
- Scope: Modbus/TCP, Modbus RTU, Modbus Security, Siemens S7-1200/S7-1500 and Schneider Modicon M580 communication modules.
- Decision: refine three existing protocol records and two existing product families; no duplicate protocol/product families.
- Safety: documentation-only research; no device or network was accessed.

## 1. Current official documents

The Modbus Organization's specification index checked 2026-11-09 lists Application Protocol V1.1b3, TCP/IP Messaging Implementation Guide V1.0b, Serial Line Protocol and Implementation Guide V1.02 (recommended for new implementations), and Modbus Security Protocol. A separate 1996 serial document is marked obsolete and for legacy applications only.

Primary sources:
- https://www.modbus.org/modbus-specifications
- https://www.modbus.org/docs/Modbus_Application_Protocol_V1_1b3.pdf
- https://www.modbus.org/file/secure/messagingimplementationguide.pdf
- https://www.modbus.org/file/secure/modbusoverserial.pdf
- https://www.modbus.org/file/secure/modbussecurityprotocol.pdf

## 2. Protocol boundaries

### Classic Modbus/TCP

The TCP/IP guide describes client/server roles and gateways connecting TCP/IP devices to serial Modbus sub-networks. TCP/502 is the conventional port for classic Modbus/TCP.

The classic application profile has no native cryptographic peer authentication, confidentiality or message integrity. The guide's optional remote-IP access-control module can allow/refuse TCP connections using configured client IP addresses. This is a connection filter, not cryptographic client identity, per-user authorization or message integrity.

Application function codes do not prove that an endpoint implements every function or maps the same addresses. A gateway may route a request toward a serial slave, with Unit Identifier used for downstream selection. A TCP-side record does not establish downstream slave inventory or serial settings.

### Modbus RTU

RTU is a serial framing profile, not an IP service; it has no TCP/UDP default port. The current V1.02 guide documents serial framing and communication parameters. CRC and parity detect transmission errors; they do not provide cryptographic peer authentication, authorization, confidentiality or tamper-resistant message integrity.

Physical medium, baud/parity settings, master boundary, gateway behavior and downstream devices depend on actual equipment and configuration. A serial-to-TCP gateway does not secure the downstream RTU segment.

### Modbus Security

Modbus Security is a distinct profile. Specification V3.6 defines MBAP encapsulation in TLS over TCP/802, TLS 1.2 or later, mutual X.509v3 authentication of TLS client and server, confidentiality, message integrity and anti-replay.

Authentication and authorization are separate. Certificate role information can support authorization, but role-to-right mappings, resource/function enforcement and deployment policy are implementation-specific. The specification defines capabilities; it does not prove product support, enablement or provisioning.

Do not infer Modbus Security from classic TCP/502, HTTPS management, SNMPv3, IPsec, a generic secure product claim or a port scan.

## 3. Siemens SIMATIC

Siemens STEP 7 V21 documentation (publication 11/2025) describes MB_CLIENT/MB_SERVER for S7-1200 and S7-1500. The documented library/firmware matrix is CPU-specific: S7-1200 FW V4.0 supports through library V3.1; S7-1200 FW V4.1+ and S7-1500 support the listed library versions.

Siemens states MB_SERVER clients receive read/write access to process-image inputs/outputs and the DB/bit-memory area mapped as holding registers. Optional IP restriction is available; TCON_IP_v4 default 0.0.0.0 means any IP address. These are instruction/configuration capabilities, not proof that a deployed program calls MB_SERVER or exposes a populated writable map.

The S7-1500 Communication Function Manual A5E03735815-AM, 11/2024, section 5.6.4.5 documents Secure OUC with Modbus TCP for S7-1500 FW V2.5+ using TCON_IP_V4_SEC or TCON_QDN_SEC and TLS certificates. ActivateSecureConn controls the secure connection; FALSE permits unsecure TCP. The server can request a client X.509 certificate.

The cited Siemens manual does not establish wire-compatibility with the separate Modbus Security TCP/802 specification or its certificate role-extension authorization model. Keep compatibility UNKNOWN unless primary product documentation proves it.

Siemens primary sources:
- MB_CLIENT V21: https://docs.tia.siemens.cloud/r/en-us/v21/modbus-tcp-s7-1200-s7-1500-s7-1200-g2/modbus-tcp-for-the-library-versions-v4.0-and-later-of-the-s7-1200-cpus-and-as-of-v3.x-of-the-s7-1500-cpus-s7-1200-s7-1500-s7-1200-g2/mb_client-communicating-via-profinet-as-a-modbus-tcp-client-s7-1200-s7-1500-s7-1200-g2/description-of-mb_client-s7-1200-s7-1500-s7-1200-g2
- MB_SERVER V21: https://docs.tia.siemens.cloud/r/en-us/v21/modbus-tcp-s7-1200-s7-1500-s7-1200-g2/modbus-tcp-for-the-library-versions-v4.0-and-later-of-the-s7-1200-cpus-and-as-of-v3.x-of-the-s7-1500-cpus-s7-1200-s7-1500-s7-1200-g2/mb_server-communicating-via-profinet-as-a-modbus-tcp-server-s7-1200-s7-1500-s7-1200-g2/description-of-mb_server-s7-1200-s7-1500-s7-1200-g2
- S7-1500 Communication Function Manual: https://support.industry.siemens.com/dl/files/925/59192925/att_901175/v3/s71500_communication_function_manual_en-US_en-US.pdf

## 4. Schneider Modicon M580

Schneider identifies BMENOC0302 and BMENOC0302H as M580 performance communication modules with embedded EtherNet/IP and Modbus TCP server/client. Schneider separately lists HTTPS, IPsec IKEv2, SNMPv3 and NTPv4; BMENOC0302H also lists Hot Standby. Those features do not establish that Modbus application traffic uses TLS or Modbus Security TCP/802.

Guide NNZ44174 version 01, released 2025-08-01, covers both modules. Exact model, hardware/firmware, configuration, exposed services and memory map remain site-specific.

Schneider primary sources:
- BMENOC0302: https://www.se.com/us/en/product/BMENOC0302/communication-module-modicon-m580-performance-ethernet-ip-modbus-tcp/
- BMENOC0302H: https://www.se.com/us/en/product/BMENOC0302H/communication-module-modicon-m580-performance-ethernet-ip-modbus-tcp-for-severe-environments/
- NNZ44174: https://www.se.com/us/en/download/document/NNZ44174/

## 5. Evidence mapping

| Evidence received | Defensible claim | Must remain UNKNOWN |
|---|---|---|
| Port 502 in approved inventory/offline capture | TCP/502 appears in that evidence | Exact product, supported functions, memory map, authentication, accepted writes, Modbus Security support |
| Vendor family/manual describes MB_CLIENT/MB_SERVER | Documented capability under stated prerequisites | Whether block is loaded/called, active role/service, CPU firmware/library and map |
| Product page lists HTTPS/IPsec/SNMPv3 and Modbus TCP | These are separate documented features | TLS on Modbus application traffic; compatibility with TCP/802 |
| Project export explicitly identifies MB_SERVER and mapped memory/permissions | Supplied configuration declares those mappings | Actual reachability/runtime state unless separately observed |
| Exact product docs and configuration evidence establish Modbus Security | Standard profile may be matched within exact product/version scope | Certificate trust/validity and effective authorization unless separately evidenced |
| Serial gateway identified | Candidate bridge between TCP and serial | Downstream RTU devices, addresses, medium, parity, baud and access controls |

No port, function-code list, family name or generic product security statement proves a deployed endpoint or vulnerability. The existing unauthenticated-write gate must not trigger from port 502 or service_auth=none alone.

## 6. Repository decision

- Retained MODBUS-TCP, MODBUS-RTU and MODBUS-SECURITY; protocol index remains 28 records.
- Refined the three protocol summaries and detailed profiles with current source attribution, serial edition, IP-filter caveat, TLS requirements and product-specific limits.
- Enriched SIEMENS-SIMATIC and SCHNEIDER-MODICON-M580; no new family was counted.
- Added ten source records.
- No CVE, asset observation, vulnerability applicability or site deployment was asserted.

This describes standards/vendor documentation only. It does not authorize active tests, device I/O, writes, scans or changes to live OT systems.
