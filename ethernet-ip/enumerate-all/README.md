# EtherNet/IP — `oida ethernetip <IP> --enumerate-all`

Detection of OIDA's master enumeration switch (`-a` / `--enumerate-all`) against
an EtherNet/IP / CIP device on TCP **44818**.

## What `--enumerate-all` does

Per the OIDA docs, `-a` turns on, in one pass:
**ListIdentity + ListServices + ListInterfaces + CIP object enumeration + the
CIP-Security dump** (and raises `--maxclass` to 255 for a full object walk).
Before the CIP walk, OIDA registers an EtherNet/IP session.

Encapsulation command = 2-byte little-endian field at **offset 0** of each
request:

| Operation        | Enc. command | Bytes      | OIDA phase            |
|------------------|--------------|------------|-----------------------|
| ListServices     | 0x0004       | `04 00`    | capability discovery  |
| ListIdentity     | 0x0063       | `63 00`    | identity (no session) |
| ListInterfaces   | 0x0064       | `64 00`    | interface list        |
| RegisterSession  | 0x0065       | `65 00`    | session setup         |
| SendRRData       | 0x006F       | `6f 00`    | carries CIP requests  |

Inside `SendRRData`, the CIP object walk uses **Get_Attribute_Single**
(service `0x0e`) with a logical **class** segment (`0x20`), e.g. probing
Identity (0x01), TCP/IP (0xF5), Ethernet Link (0xF6), Assembly (0x04)…

## Rules

| SID       | Layer       | Matches                                   | Priority |
|-----------|-------------|-------------------------------------------|----------|
| 9999960   | atomic      | ListIdentity `0x63`                       | 3        |
| 9999961   | atomic      | RegisterSession `0x65`                    | 3        |
| 9999962   | atomic      | ListServices `0x04`                       | 3        |
| 9999963   | atomic      | ListInterfaces `0x64`                     | 3        |
| 9999964   | atomic      | CIP Get_Attribute_Single (`0x6f`+`0e 03 20`) | 3     |
| 9999970   | correlation | all five, same `ip_pair`, 30 s window     | 1        |

Each atomic rule sets an `xbits` flag with `track ip_pair, expire 30`. The
correlation rule (9999970) fires on the CIP-enumeration packet **only** when the
four other flags are already set for the same IP pair — the OIDA signature, not
a lone ListIdentity from an HMI.

File: [`oida_ethernetip_enumerate_all.rules`](oida_ethernetip_enumerate_all.rules)

## Stand up a lab target (mock) to capture

OIDA needs a device to talk to. Use the `cpppo` EtherNet/IP server as a mock, in
Docker:

```bash
docker run --rm -it -p 44818:44818 python:3.12-slim bash -lc \
  "pip install cpppo >/dev/null && \
   python -m cpppo.server.enip -v Scada=INT[1000]"
```

Then, from another terminal, run OIDA against it and capture:

```bash
# capture first (loopback or the docker bridge iface)
sudo tcpdump -i any 'tcp port 44818' -w oida_enumerate_all.pcapng &

# the fingerprinted command
oida ethernetip 127.0.0.1 --enumerate-all      # confirm exact flag with: oida ethernetip -h

# stop tcpdump (fg; Ctrl-C) when OIDA finishes
```

> ⚠️ Lab / authorised targets only. `cpppo` is a simulator; against a real Logix
> controller `--dump-tags`/`--cpu-stop` are real control actions.

## Calibrate the rules against the capture

The `content:` bytes above are hypotheses from the EtherNet/IP spec. Confirm them
on the real capture before opening the PR:

```bash
# see the encapsulation command sequence OIDA actually sends
tshark -r oida_enumerate_all.pcapng -Y 'enip' \
       -T fields -e frame.number -e enip.command -e cip.service

# validate the rules replay
suricata -r oida_enumerate_all.pcapng \
         -S oida_ethernetip_enumerate_all.rules \
         -l /tmp/oida-enip --runmode single -k none
grep -o '\[1:[0-9]*' /tmp/oida-enip/fast.log | sed 's/\[1://' | sort -nu
# expected: 9999960 9999961 9999962 9999963 9999964 9999970
```

Keep only operations OIDA **always** performs; adjust offsets/bytes if the
capture differs (CIP service/path, session order).

## Reference capture

Place the capture here as **`oida_enumerate_all.pcapng`** and, optionally, a
screenshot `oida_ethernetip_enumerate_all.png` of the OIDA run — mirroring
`s7comm/s7 -i/` and `OPC-UA/get-endpoint/`.

## False positives
- A single `ListIdentity` is normal discovery (RSLinx, asset tools) → that is
  why atomic rules are priority 3 and the **correlation** (all five ops) is the
  real signal.
- Baseline normal plant traffic before switching any rule from alert to drop.

## MITRE ATT&CK for ICS
- T0846 Remote System Discovery · T0888 Remote System Information Discovery
- (follow-up `--write`/`--cpu-stop`: T0855 Unauthorized Command Message, T0816
  Device Restart/Shutdown)
