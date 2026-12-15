"""Create a synthetic one-AP PCAPNG for the Capture Evidence demo, entirely offline."""
from pathlib import Path


def write_demo(path: Path) -> None:
    from scapy.layers.dot11 import Dot11, Dot11Beacon, Dot11Elt, RadioTap
    from scapy.utils import PcapNgWriter

    address = "02:00:00:00:00:01"
    beacon = (
        RadioTap()
        / Dot11(type=0, subtype=8, addr1="ff:ff:ff:ff:ff:ff", addr2=address, addr3=address)
        / Dot11Beacon(cap="ESS+privacy")
        / Dot11Elt(ID=0, info=b"TestAP")
        / Dot11Elt(ID=3, info=b"\x01")
        / Dot11Elt(ID=48, info=bytes.fromhex("0100000fac040100000fac040100000fac08c000"))
    )
    if path.exists():
        raise FileExistsError(path)
    with PcapNgWriter(str(path)) as writer:
        writer.write(beacon)


if __name__ == "__main__":
    target = Path("demo.pcapng").resolve()
    try:
        write_demo(target)
    except FileExistsError:
        raise SystemExit(f"File already exists, left unchanged: {target}")
    print(f"Synthetic TestAP: {target}")
