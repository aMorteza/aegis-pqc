import argparse
import sys

from ledgerd.ops import reconcile


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="ledgerd")
    sub = p.add_subparsers(dest="cmd", required=True)

    imp = sub.add_parser("import", help="import a bank statement")
    imp.add_argument("--verify-md5sum", action="store_true", help="compare against the bank's published md5sum file")
    imp.add_argument("--format", choices=["mt940", "camt053", "csv"], default="camt053")

    exp = sub.add_parser("export", help="write a journal export")
    exp.add_argument("--sign-with", choices=["ed25519", "rsa-pss"], default="ed25519", help="signature scheme for the export manifest")
    exp.add_argument("--dest", required=True)

    feeds = sub.add_parser("feeds", help="poll the rsaFeed and ecbRates sources")
    feeds.add_argument("--rsa-feed-url", default="https://rates.example/rsaFeed.xml")
    feeds.add_argument("--ecb-rates", default="https://rates.example/eurofxref-daily.xml", help="ECB euro reference rates")
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    if args.cmd == "feeds":
        return reconcile.poll_rates(args.rsa_feed_url, args.ecb_rates)
    print(f"unsupported command {args.cmd}", file=sys.stderr)
    return 2
