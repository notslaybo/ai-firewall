"""Installable collector CLI for macOS/Linux tcpdump and existing PCAP streams."""
import argparse
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from .pcap import packets, transport
from .flows import FlowWriter


def main(argv=None):
    parser=argparse.ArgumentParser(description='Collect real TCP/UDP metadata locally. No blocking or model scoring.')
    commands=parser.add_subparsers(dest='command',required=True)
    for name in ('capture','ingest-pcap'):
        command=commands.add_parser(name)
        command.add_argument('--output',type=Path,required=True,help='New CSV file; existing files are never overwritten')
        command.add_argument('--max-flows',type=int,default=100000)
        if name=='capture':
            command.add_argument('--interface',required=True,help='Specific authorized interface, such as en0 or eth0')
        else: command.add_argument('--input',type=Path,help='Classic PCAP file; omit to read stdin')
    args=parser.parse_args(argv)
    if args.max_flows<1: parser.error('--max-flows must be positive')
    child=None;input_file=None;writer=None
    seen=accepted=skipped=0
    try:
        if args.command=='capture':
            binary=shutil.which('tcpdump')
            if not binary: raise ValueError('tcpdump is required. Install it through your OS package manager.')
            if not args.interface or args.interface.startswith('-') or len(args.interface)>128:
                raise ValueError('Use a valid explicit interface name.')
        # Create private output before starting capture; never overwrite existing records.
        fd=os.open(args.output,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        with os.fdopen(fd,'w',newline='') as output:
            writer=FlowWriter(output,args.max_flows)
            if args.command=='capture':
                print('Starting read-only capture. If permission is denied, use the privileged tcpdump pipe documented in collector/README.md.',file=sys.stderr)
                child=subprocess.Popen([binary,'-p','-n','-U','-s','128','-i',args.interface,'-w','-','ip or ip6'],stdout=subprocess.PIPE)
                stream=child.stdout
            elif args.input:
                input_file=args.input.open('rb');stream=input_file
            else: stream=sys.stdin.buffer
            try:
                for stamp,size,packet,linktype in packets(stream):
                    seen+=1;connection=transport(packet,linktype)
                    if connection is None: skipped+=1;continue
                    writer.add(stamp,size,connection);accepted+=1
            finally:
                # On stop/error the current bucket is partial, never marked complete.
                writer.flush(complete=False)
            if child and child.wait()!=0:
                raise ValueError('tcpdump failed. Check interface and capture permissions; no automatic privilege escalation is performed.')
        print(json.dumps(dict(packets_seen=seen,packets_accepted=accepted,packets_skipped=skipped,flow_records=writer.written,output=str(args.output))),file=sys.stderr)
        return 0
    except KeyboardInterrupt:
        print('Collection stopped; the final window is partial.',file=sys.stderr)
        return 0
    except (OSError,ValueError) as error:
        print(f'Collector error: {error}',file=sys.stderr)
        return 1
    finally:
        if input_file: input_file.close()
        if child:
            if child.stdout: child.stdout.close()
            if child.poll() is None:
                child.terminate()
                try:child.wait(timeout=5)
                except subprocess.TimeoutExpired:child.kill();child.wait()


if __name__=='__main__': sys.exit(main())
