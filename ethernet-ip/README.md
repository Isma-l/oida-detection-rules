# OIDA EtherNet/IP (CIP) — capability map

`oida ethernetip <IP>` speaks EtherNet/IP (CIP over TCP/UDP **44818**, implicit
I/O on UDP 2222). The protocol is unauthenticated in its base form: reaching the
port is reaching the control logic. OIDA's work is **enumeration first**
(identify → map objects/tags → find writable points), with gated destructive
commands on top.

Source: https://getoida.dev/protocols/ethernetip/ · deps: `pycomm3`

## OIDA command surface

| OIDA flag(s)                         | Behaviour                                             | Detectable operation(s)                          |
|--------------------------------------|-------------------------------------------------------|--------------------------------------------------|
| `-i`                                 | ListIdentity, no session (vendor/product/fw/serial)   | ENIP ListIdentity `0x63`                         |
| `-a` / `--enumerate-all`             | ListIdentity + ListServices + ListInterfaces + RegisterSession + CIP object walk + CIP-Security dump | `0x63 0x04 0x64 0x65` + CIP `Get_Attribute_Single` |
| `-e` / `--enumerate-objects`         | CIP class/instance/attribute walk (Get_Attribute_Single) | SendRRData `0x6f` + CIP `0x0e`                 |
| `--full-scan --dump-tags --show-udts`| Rockwell Logix tag DB upload + UDT/AOI defs           | CIP symbolic reads (pycomm3 LogixDriver)         |
| `--discover-routes --route-path`     | Chassis/backplane route mapping, cross-slot reads     | Port Object `0xF4`, routed CIP                   |
| `-D` / `--download-files`            | File Object `0x37` download (firmware/config/logs)    | CIP File Object reads                            |
| `--write`                            | Write-access probing on discovered attributes         | CIP Set_Attribute_Single `0x10`                  |
| `--fuzz --confirm`                   | Type-aware attribute fuzzing (gated)                  | mutating CIP writes                              |
| `--cpu-stop --confirm`               | Halt PLC (destructive, gated)                         | SendRRData `0x6f` raw multi_cip_command          |
| `--crash-ethernet` / `--reset-ethernet` | Drop/reset the comms NIC (destructive, gated)      | malformed/Reset CIP                              |

## Fingerprinted command in this folder

### `oida ethernetip <IP> --enumerate-all` → [`enumerate-all/`](enumerate-all/)

The master enumeration switch. One invariant sequence of encapsulation
operations plus a CIP object walk — a strong, stable fingerprint that
distinguishes an OIDA sweep from a controller's normal clients.

| SID       | Behaviour                                             |
|-----------|-------------------------------------------------------|
| 9999960   | ListIdentity `0x63`                                   |
| 9999961   | RegisterSession `0x65`                                |
| 9999962   | ListServices `0x04`                                   |
| 9999963   | ListInterfaces `0x64`                                 |
| 9999964   | CIP object enumeration (Get_Attribute_Single)         |
| 9999970   | correlation 5/5 — full EtherNet/IP enumerate-all fingerprint |

SID range reserved for EtherNet/IP: **9999960–9999980**.

## Not yet done (ideas for follow-up commands)
- `cpu-stop/` → the destructive `--cpu-stop` fingerprint (priority 2). A disabled
  placeholder rule (9999975) is already in `enumerate-all/…rules`.
- `dump-tags/` — Logix symbolic tag upload.
- `download-files/` — CIP File Object (0x37) extraction.
