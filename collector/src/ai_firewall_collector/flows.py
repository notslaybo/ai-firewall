"""Directional five-tuple records split at five-minute UTC boundaries."""
import csv
import hashlib
import uuid
from datetime import datetime, timezone

FIELDS=['flow_id','timestamp','source_ip','destination_ip','source_port','destination_port',
        'protocol','bytes','packets','duration_ms','collector_version','window_complete']


class FlowWriter:
    def __init__(self, output, max_flows=100000):
        self.writer=csv.DictWriter(output,fieldnames=FIELDS)
        self.writer.writeheader();output.flush()
        self.output=output;self.flows={};self.capture_id=uuid.uuid4().hex
        self.latest=None;self.max_flows=max_flows;self.written=0;self.first_window=True

    def add(self, timestamp, original_bytes, connection):
        window=int(timestamp//300)*300
        if self.latest is not None and window < self.latest:
            raise ValueError('Out-of-order window: timestamps must be chronological across five-minute windows.')
        if self.latest is not None and window > self.latest: self.flush(complete=True)
        self.latest=window
        key=(window,)+connection
        if key not in self.flows:
            if len(self.flows)>=self.max_flows:
                raise ValueError('Active-flow limit reached; narrow the capture filter or interface.')
            self.flows[key]=[timestamp,timestamp,0,0]
        flow=self.flows[key]
        flow[0]=min(flow[0],timestamp);flow[1]=max(flow[1],timestamp)
        flow[2]+=original_bytes;flow[3]+=1

    def flush(self, complete=False):
        for key,(first,last,byte_count,packet_count) in sorted(self.flows.items()):
            _,src,dst,sport,dport,protocol=key
            identity=hashlib.sha256((self.capture_id+repr(key)).encode()).hexdigest()[:24]
            self.writer.writerow(dict(flow_id=identity,timestamp=datetime.fromtimestamp(first,timezone.utc).isoformat(),
                source_ip=src,destination_ip=dst,source_port=sport,destination_port=dport,protocol=protocol,
                bytes=byte_count,packets=packet_count,duration_ms=round((last-first)*1000,3),
                collector_version='0.1.0a1',window_complete=str(complete and not self.first_window).lower()))
            self.written+=1
        self.flows.clear();self.output.flush();self.first_window=False
