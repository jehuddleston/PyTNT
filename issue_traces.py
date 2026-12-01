import argparse
from scamper import (
    ScamperCtrl,
    ScamperFile,
)

from datetime import timedelta

def main():

    parser = argparse.ArgumentParser()
    parser.add_argument('-i','--ips',required=True)
    parser.add_argument('-o','--out',default='traces.warts.gz')
    parser.add_argument('-m','--mux')
    parser.add_argument('-t', '--timeout', type=int)
    args = parser.parse_args()

    ips = []

    with open(args.ips,'r') as f:
        ips.extend([line.strip() for line in f if line.strip() != ''])

    n_ips = len(ips)

    with (ScamperFile(args.out, "w") as outfile,
          ScamperCtrl(outfile=outfile) as ctrl):

        nvps = 0

        if args.mux:
            ctrl.add_mux(args.mux)
            vps = ctrl.vps()
            nvps = len(vps)
            ctrl.add_vps(vps)

        if nvps == 0:
            print("Error: No VPs found")
            return

        print(f"Using {nvps} vantage points!")

        for ip in ips:
            ctrl.do_trace(ip, method='icmp-paris', squeries=5)
        print(f'Sent {n_ips} traces!')
        received = 0
        print("", end=f"Received {received}/{n_ips} traces\r")
        for o in ctrl.responses(timeout=args.timeout):
            print("", end=f"Received {received}/{n_ips} traces\r")
            if o != None:
                received += 1
        print("", end=f"Received {received}/{n_ips} traces\r\n")
        if ctrl.is_done():
            print("Done!")
        else:
            print("Timed out!")


if __name__=='__main__':
    main()
