# EntryNav2 Store — Fault Reader

> [!WARNING]
> Installing or modifying this software can brick your head unit. Recovery may require professional service or replacement, at your expense. Provided AS IS; use at your own risk, subject to applicable law. [Read the risk and liability disclaimer](DISCLAIMER.md).

Read-only fault-memory (DTC) reader for the EntryNav2 Store. It reads stored
diagnostic trouble codes from the vehicle over BMW ENET/HSFZ using UDS
`ReadDTCInformation` (`19 02`) and shows them on the iDrive display.

**Read-only by design.** It never sends `ClearDiagnosticInformation` (`0x14`),
`SecurityAccess` (`0x27`), `RoutineControl` (`0x31`), or any write/session
unlock. It only reads.

> Status: **prototype, emulator stage.** The client transport and parsing are
> verified end-to-end against a mock gateway. Running on a real head unit is
> **not yet proven** — see [Open blockers](#open-blockers). Do not expect this
> to install and work on a car today.

## Run (host / emulator)

```sh
python3 fault_read.py --host 169.254.76.130 --scan      # sweep common ECUs
python3 fault_read.py --host 169.254.76.130 --ecu 0x12  # one ECU (DME)
python3 fault_read.py --host 169.254.76.130 --json      # machine-readable
```

`--host` is the gateway (ZGW) IP, `169.254.76.130` on MINI F56. `--mask` sets
the UDS DTC status mask (default `0xFF`, any). Output decodes the ISO 14229
status byte (confirmed, pending, testFailed, …).

## Test

```sh
python3 -m unittest discover -s tests -v
```

The tests run the real client over a real TCP socket against `tests/mock_zgw.py`,
a synthetic gateway that speaks the HSFZ frame format (auto-announce, ACK,
ResponsePending `0x78`, `ERR_DEST` for unroutable ECUs). No vehicle, no emulator.

## Store packaging

This repository follows the one-app-per-repo Store contract.

- [`entrynav2-store.json`](entrynav2-store.json) — schema 3 manifest. App id
  `fault-reader`, permissions `vehicle-bus` (reads diagnostic messages) and
  `network` (opens its own connection to the gateway).
- [`.github/workflows/entrynav2-store.yml`](.github/workflows/entrynav2-store.yml)
  — validates pull requests and publishes full GitHub releases via
  `elsi06/entrynav2_store@v1`. Needs the repository secret
  `ENTRYNAV2_STORE_SIGNING_KEY` (RSA private key).

Create the signing key and store it as the secret:

```sh
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out publisher-private.pem
```

Validate locally from an `entrynav2_store` checkout:

```sh
python3 /path/to/entrynav2_store/hu_store/publisher.py validate \
  --root . --repository elsi06/entrynav2-fault-reader --version 0.1.0
```

## Open blockers

Before this is a real on-car app, four things are unproven. The first two
decide whether a head-unit-resident app can act as a tester at all:

1. **Head-unit outbound firewall.** The HU's own iptables policy on untagged
   `vbr0` is `OUTPUT DROP` except DHCP. An app opening an outbound connection
   to the gateway on `6801` needs a firewall rule / elevated rights.
2. **Gateway accepts the HU as tester.** The real ZGW must route diagnostic
   requests from the HU's internal source address. Today the HU is a diagnostic
   *server/proxy*, not a proven tester client.
3. **Python runtime on the head unit.** Store apps install native programs to
   `bin/`. This app currently ships a Python entry point; the HU needs a Python
   interpreter, or the script must be frozen/compiled for armhf.
4. **HMI plugin.** There is no iDrive UI plugin yet to launch the reader and
   render results on the display.

Items 1–2 are only decidable on a real car or with a gateway-firmware emulator.

## Relationship to the tester

The HSFZ/UDS logic is ported from the Bimmercode external tester (laptop →
ENET → gateway). This app runs from the opposite side — on the head unit — which
is why blockers 1–2 exist.

## License

Available under the [MIT License](LICENSE). Use at your own risk; see the [risk and liability disclaimer](DISCLAIMER.md).
